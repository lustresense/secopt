package rules

import (
	"regexp"

	"github.com/lustresense/secopt/internal/model"
)

var (
	reRbUnsafeExec  = regexp.MustCompile(`\b(?:Marshal\.load|YAML\.load|instance_eval)\s*\(|\bsend\s*\(\s*params\[`)
	reRbCmdInterp   = regexp.MustCompile(`\bsystem\s*\(\s*"[^"]*#\{|%x\{[^}]*#\{|` + "`" + `[^` + "`" + `]*#\{`)
	reRbXSS         = regexp.MustCompile(`\.html_safe\b|\braw\s*\(`)
	reRbSQLi        = regexp.MustCompile(`\.where\s*\(\s*"[^"]*#\{|\.order\s*\(\s*params\[`)
	reRbRailsBypass = regexp.MustCompile(`params\.permit!|skip_before_action\s+:verify_authenticity_token`)
)

func rubyRules() []Rule {
	return []Rule{
		simpleRegexRule(model.RuleMeta{
			ID: "RB-001", Category: "sast",
			Languages: []model.Language{model.LangRuby}, Severity: model.SevCritical,
			Title: "Unsafe Ruby deserialization/eval/dynamic send", Description: "Marshal.load, YAML.load, instance_eval, or send(params[...]) allows arbitrary code execution.",
			Remediation: "Use JSON.parse, YAML.safe_load, and strict method allowlists.", CWE: "CWE-502",
		}, reRbUnsafeExec),
		simpleRegexRule(model.RuleMeta{
			ID: "RB-002", Category: "sast",
			Languages: []model.Language{model.LangRuby}, Severity: model.SevHigh,
			Title: "Ruby shell command interpolation", Description: "Interpolating variables inside system(), %x{}, or backticks risks command injection.",
			Remediation: "Pass discrete arguments to system(cmd, arg1, arg2).", CWE: "CWE-78",
		}, reRbCmdInterp),
		simpleRegexRule(model.RuleMeta{
			ID: "RB-003", Category: "web",
			Languages: []model.Language{model.LangRuby}, Severity: model.SevHigh,
			Title: "Rails raw HTML (.html_safe / raw()) XSS", Description: "Marking untrusted strings html_safe or calling raw() disables ERB auto-escaping.",
			Remediation: "Let ERB auto-escape or sanitize explicitly with ActionView sanitize().", CWE: "CWE-79",
		}, reRbXSS),
		simpleRegexRule(model.RuleMeta{
			ID: "RB-004", Category: "sast",
			Languages: []model.Language{model.LangRuby}, Severity: model.SevHigh,
			Title: "ActiveRecord SQL injection", Description: "String interpolation inside .where() or unvalidated params in .order() enables SQL injection.",
			Remediation: "Use hash conditions/bind placeholders and allowlist sort columns.", CWE: "CWE-89",
		}, reRbSQLi),
		simpleRegexRule(model.RuleMeta{
			ID: "RB-005", Category: "web",
			Languages: []model.Language{model.LangRuby}, Severity: model.SevHigh,
			Title: "Rails mass assignment or CSRF disabled", Description: "params.permit! permits mass assignment; skipping verify_authenticity_token disables CSRF.",
			Remediation: "Explicitly enumerate permitted params and keep CSRF protection active.", CWE: "CWE-915",
		}, reRbRailsBypass),
	}
}
