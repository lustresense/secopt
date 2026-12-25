package rules

import (
	"regexp"
	"strings"

	"github.com/lustresense/secopt/internal/model"
	"github.com/lustresense/secopt/internal/walker"
)

var (
	rePySSTI         = regexp.MustCompile(`\b(?:jinja2\.Template|Template|render_template_string|mark_safe)\s*\(|\bEnvironment\s*\([^)]*autoescape\s*=\s*False`)
	rePyDjangoDebug  = regexp.MustCompile(`^\s*DEBUG\s*=\s*True\b|^\s*ALLOWED_HOSTS\s*=\s*\[\s*["']\*["']\s*\]`)
	rePyDjangoCSRF   = regexp.MustCompile(`@csrf_exempt\b|^\s*CSRF_COOKIE_SECURE\s*=\s*False\b|^\s*SESSION_COOKIE_HTTPONLY\s*=\s*False\b`)
	rePyFastAPICORS  = regexp.MustCompile(`CORSMiddleware\s*\(`)
	rePyExtractAll   = regexp.MustCompile(`\.(?:extractall)\s*\(`)
	rePyMktemp       = regexp.MustCompile(`\btempfile\.mktemp\s*\(`)
	rePySQLAlchemyTx = regexp.MustCompile(`\b(?:text|\.raw)\s*\(\s*f["']|\.extra\s*\(\s*where\s*=`)
)

func pythonRules() []Rule {
	return []Rule{
		lineRule{
			meta: model.RuleMeta{
				ID: "PY-001", Category: "web",
				Languages: []model.Language{model.LangPython}, Severity: model.SevHigh,
				Title: "Python SSTI / raw HTML mark_safe", Description: "jinja2.Template, render_template_string, autoescape=False, or mark_safe risks SSTI/XSS.",
				Remediation: "Render static template files with autoescape=True and avoid mark_safe on untrusted data.", CWE: "CWE-1336",
			},
			check: func(sc *ScanContext, file walker.FileEntry, lines []string) []model.Finding {
				var out []model.Finding
				for i, line := range lines {
					if IsCommentLine(line, file.Language) {
						continue
					}
					trimmed := strings.TrimSpace(line)
					if strings.HasPrefix(trimmed, "def ") || strings.HasPrefix(trimmed, "async def ") {
						continue
					}
					if rePySSTI.MatchString(line) {
						out = append(out, makeFinding(pyMeta("PY-001"), file, i+1, line, ""))
					}
				}
				return out
			},
		},
		lineRule{
			meta: model.RuleMeta{
				ID: "PY-002", Category: "web",
				Languages: []model.Language{model.LangPython}, Severity: model.SevHigh,
				Title: "Django DEBUG=True or wildcard ALLOWED_HOSTS", Description: "Leaving DEBUG=True or ALLOWED_HOSTS=[\"*\"] in settings exposes tracebacks and enables host header attacks.",
				Remediation: "Load DEBUG and ALLOWED_HOSTS from environment variables with secure production defaults.", CWE: "CWE-489",
			},
			check: func(sc *ScanContext, file walker.FileEntry, lines []string) []model.Finding {
				var out []model.Finding
				for i, line := range lines {
					if IsCommentLine(line, file.Language) {
						continue
					}
					if rePyDjangoDebug.MatchString(line) {
						out = append(out, makeFinding(pyMeta("PY-002"), file, i+1, line, ""))
					}
				}
				return out
			},
		},
		simpleRegexRule(model.RuleMeta{
			ID: "PY-003", Category: "web",
			Languages: []model.Language{model.LangPython}, Severity: model.SevHigh,
			Title: "Django CSRF/cookie security weakened", Description: "@csrf_exempt, CSRF_COOKIE_SECURE=False, or SESSION_COOKIE_HTTPONLY=False weakens session/CSRF protection.",
			Remediation: "Remove @csrf_exempt on state-changing views and keep cookie security flags True.", CWE: "CWE-352",
		}, rePyDjangoCSRF),
		lineRule{
			meta: model.RuleMeta{
				ID: "PY-004", Category: "web",
				Languages: []model.Language{model.LangPython}, Severity: model.SevHigh,
				Title: "FastAPI/Starlette CORS wildcard with credentials", Description: "CORSMiddleware allows origin '*' alongside allow_credentials=True.",
				Remediation: "Set explicit trusted origins in allow_origins when allow_credentials=True.", CWE: "CWE-942",
			},
			check: func(sc *ScanContext, file walker.FileEntry, lines []string) []model.Finding {
				var out []model.Finding
				for i, line := range lines {
					if IsCommentLine(line, file.Language) {
						continue
					}
					if rePyFastAPICORS.MatchString(line) {
						win := CallWindow(lines, i, 5)
						if (strings.Contains(win, `"*"`) || strings.Contains(win, `'*'`)) && strings.Contains(win, "allow_credentials=True") {
							out = append(out, makeFinding(pyMeta("PY-004"), file, i+1, line, ""))
						}
					}
				}
				return out
			},
		},
		lineRule{
			meta: model.RuleMeta{
				ID: "PY-005", Category: "sast",
				Languages: []model.Language{model.LangPython}, Severity: model.SevHigh,
				Title: "Archive Zip Slip via extractall()", Description: "tarfile/zipfile extractall() without member path validation allows writing arbitrary files outside target dir.",
				Remediation: "Validate each member path stays inside destination dir (or use tarfile filter='data' in Python 3.12+).", CWE: "CWE-22",
			},
			check: func(sc *ScanContext, file walker.FileEntry, lines []string) []model.Finding {
				var out []model.Finding
				for i, line := range lines {
					if IsCommentLine(line, file.Language) {
						continue
					}
					if rePyExtractAll.MatchString(line) {
						win := SurroundingWindow(lines, i, 4, 1)
						if strings.Contains(win, `filter="data"`) || strings.Contains(win, `filter='data'`) || strings.Contains(win, "commonpath") || strings.Contains(win, "is_relative_to") {
							continue
						}
						out = append(out, makeFinding(pyMeta("PY-005"), file, i+1, line, ""))
					}
				}
				return out
			},
		},
		simpleRegexRule(model.RuleMeta{
			ID: "PY-006", Category: "sast",
			Languages: []model.Language{model.LangPython}, Severity: model.SevMedium,
			Title: "Insecure tempfile.mktemp() race condition", Description: "tempfile.mktemp() introduces a TOCTOU symlink/file-clobber race.",
			Remediation: "Use tempfile.NamedTemporaryFile or tempfile.mkstemp().", CWE: "CWE-377",
		}, rePyMktemp),
		simpleRegexRule(model.RuleMeta{
			ID: "PY-007", Category: "sast",
			Languages: []model.Language{model.LangPython}, Severity: model.SevMedium,
			Title: "SQLAlchemy/Django raw f-string SQL query", Description: "Interpolating f-strings into text()/.raw()/.extra(where=) risks SQL injection.",
			Remediation: "Use bound parameters (:param) or ORM filters.", CWE: "CWE-89",
		}, rePySQLAlchemyTx),
	}
}

var pyMetaCache = map[string]model.RuleMeta{
	"PY-001": {ID: "PY-001", Category: "web", Languages: []model.Language{model.LangPython}, Severity: model.SevHigh, Title: "Python SSTI / raw HTML mark_safe", Description: "jinja2.Template, render_template_string, autoescape=False, or mark_safe risks SSTI/XSS.", Remediation: "Render static template files with autoescape=True and avoid mark_safe on untrusted data.", CWE: "CWE-1336"},
	"PY-002": {ID: "PY-002", Category: "web", Languages: []model.Language{model.LangPython}, Severity: model.SevHigh, Title: "Django DEBUG=True or wildcard ALLOWED_HOSTS", Description: "Leaving DEBUG=True or ALLOWED_HOSTS=[\"*\"] in settings exposes tracebacks and enables host header attacks.", Remediation: "Load DEBUG and ALLOWED_HOSTS from environment variables with secure production defaults.", CWE: "CWE-489"},
	"PY-004": {ID: "PY-004", Category: "web", Languages: []model.Language{model.LangPython}, Severity: model.SevHigh, Title: "FastAPI/Starlette CORS wildcard with credentials", Description: "CORSMiddleware allows origin '*' alongside allow_credentials=True.", Remediation: "Set explicit trusted origins in allow_origins when allow_credentials=True.", CWE: "CWE-942"},
	"PY-005": {ID: "PY-005", Category: "sast", Languages: []model.Language{model.LangPython}, Severity: model.SevHigh, Title: "Archive Zip Slip via extractall()", Description: "tarfile/zipfile extractall() without member path validation allows writing arbitrary files outside target dir.", Remediation: "Validate each member path stays inside destination dir (or use tarfile filter='data' in Python 3.12+).", CWE: "CWE-22"},
}

func pyMeta(id string) model.RuleMeta { return pyMetaCache[id] }
