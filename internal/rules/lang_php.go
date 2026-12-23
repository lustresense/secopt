package rules

import (
	"regexp"
	"strings"

	"github.com/lustresense/secopt/internal/model"
	"github.com/lustresense/secopt/internal/walker"
)

var (
	rePHPUnserialize = regexp.MustCompile(`\bunserialize\s*\([^)]*(?:\$_GET|\$_POST|\$_COOKIE|\$_REQUEST|\$request)`)
	rePHPExec        = regexp.MustCompile(`\b(?:exec|shell_exec|system|passthru|proc_open)\s*\([^)]*\$|preg_replace\s*\(\s*["']/[^"']*/e["']`)
	rePHPInclude     = regexp.MustCompile(`\b(?:include|require|include_once|require_once)\s*\(?[^;\n]*(?:\$_GET|\$_POST|\$_REQUEST|\$request)`)
	rePHPXSS         = regexp.MustCompile(`\{!!\s*\$[^}]*!!\}|\becho\s+(?:\$_GET|\$_POST|\$_REQUEST)\b`)
	rePHPLaravel     = regexp.MustCompile(`APP_DEBUG\s*=\s*true|\$guarded\s*=\s*\[\s*\]|DB::raw\s*\(\s*["'][^"']*\$`)
	rePHPLooseCmp    = regexp.MustCompile(`(?i)\$(?:password|passwd|token|hash|sig|signature|hmac)\w*\s*(?:==|!=)\s*\$`)
)

func phpRules() []Rule {
	return []Rule{
		lineRule{
			meta: model.RuleMeta{
				ID: "PHP-001", Category: "sast",
				Languages: []model.Language{model.LangPHP}, Severity: model.SevCritical,
				Title: "Unsafe PHP unserialize() on request input", Description: "unserialize() on untrusted input allows PHP object injection and RCE.",
				Remediation: "Use json_decode() or pass ['allowed_classes' => false].", CWE: "CWE-502",
			},
			check: func(sc *ScanContext, file walker.FileEntry, lines []string) []model.Finding {
				var out []model.Finding
				for i, line := range lines {
					if IsCommentLine(line, file.Language) {
						continue
					}
					if rePHPUnserialize.MatchString(line) && !strings.Contains(line, "'allowed_classes' => false") && !strings.Contains(line, `"allowed_classes" => false`) {
						out = append(out, makeFinding(phpMeta("PHP-001"), file, i+1, line, ""))
					}
				}
				return out
			},
		},
		simpleRegexRule(model.RuleMeta{
			ID: "PHP-002", Category: "sast",
			Languages: []model.Language{model.LangPHP}, Severity: model.SevCritical,
			Title: "PHP command execution or /e regex modifier", Description: "Dynamic shell execution or preg_replace /e executes arbitrary OS commands or PHP code.",
			Remediation: "Use escapeshellarg() with strict allowlists or replace with native PHP functions and preg_replace_callback.", CWE: "CWE-78",
		}, rePHPExec),
		simpleRegexRule(model.RuleMeta{
			ID: "PHP-003", Category: "sast",
			Languages: []model.Language{model.LangPHP}, Severity: model.SevCritical,
			Title: "PHP dynamic include/require (LFI/RFI)", Description: "Including file paths derived directly from request variables permits Local/Remote File Inclusion.",
			Remediation: "Map request values through a strict static allowlist.", CWE: "CWE-98",
		}, rePHPInclude),
		simpleRegexRule(model.RuleMeta{
			ID: "PHP-004", Category: "web",
			Languages: []model.Language{model.LangPHP}, Severity: model.SevHigh,
			Title: "Unescaped Blade {!! !!} or raw echo XSS", Description: "Outputting unescaped variables enables Cross-Site Scripting.",
			Remediation: "Use Blade {{ ... }} or htmlspecialchars(..., ENT_QUOTES, 'UTF-8').", CWE: "CWE-79",
		}, rePHPXSS),
		simpleRegexRule(model.RuleMeta{
			ID: "PHP-005", Category: "web",
			Languages: []model.Language{model.LangPHP}, Severity: model.SevHigh,
			Title: "Laravel debug, mass assignment, or raw SQL injection", Description: "APP_DEBUG=true, empty $guarded=[], or interpolated DB::raw() introduces critical web risks.",
			Remediation: "Disable APP_DEBUG in prod, declare explicit $fillable fields, and bind parameters in DB::raw().", CWE: "CWE-89",
		}, rePHPLaravel),
		simpleRegexRule(model.RuleMeta{
			ID: "PHP-006", Category: "crypto",
			Languages: []model.Language{model.LangPHP}, Severity: model.SevHigh,
			Title: "PHP loose comparison (==/!=) on secret/hash", Description: "Loose equality suffers from type juggling / magic-hash bypass and timing leaks.",
			Remediation: "Use hash_equals() or strict === comparison.", CWE: "CWE-208",
		}, rePHPLooseCmp),
	}
}

var phpMetaCache = map[string]model.RuleMeta{
	"PHP-001": {ID: "PHP-001", Category: "sast", Languages: []model.Language{model.LangPHP}, Severity: model.SevCritical, Title: "Unsafe PHP unserialize() on request input", Description: "unserialize() on untrusted input allows PHP object injection and RCE.", Remediation: "Use json_decode() or pass ['allowed_classes' => false].", CWE: "CWE-502"},
}

func phpMeta(id string) model.RuleMeta { return phpMetaCache[id] }
