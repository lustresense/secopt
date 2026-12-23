package rules

import (
	"regexp"
	"strings"

	"github.com/lustresense/secopt/internal/model"
	"github.com/lustresense/secopt/internal/walker"
)

var (
	reNetDeser    = regexp.MustCompile(`\b(?:BinaryFormatter|SoapFormatter|NetDataContractSerializer|LosFormatter)\b|TypeNameHandling\.(?:All|Auto)\b`)
	reNetSQL      = regexp.MustCompile(`\bSqlCommand\s*\(\s*"[^"]*"\s*\+|\bFromSqlRaw\s*\(\s*\$"`)
	reNetProcess  = regexp.MustCompile(`\bUseShellExecute\s*=\s*true\b|\bProcess\.Start\s*\(\s*\$"`)
	reNetHtmlRaw  = regexp.MustCompile(`@Html\.Raw\s*\(`)
	reNetPostAttr = regexp.MustCompile(`\[HttpPost\]`)
	reNetCertCB   = regexp.MustCompile(`(?:ServerCertificateCustomValidationCallback|ServicePointManager\.ServerCertificateValidationCallback)\s*=\s*[^;\n]*=>\s*true`)
)

func dotNetRules() []Rule {
	return []Rule{
		simpleRegexRule(model.RuleMeta{
			ID: "NET-001", Category: "sast",
			Languages: []model.Language{model.LangDotNet}, Severity: model.SevCritical,
			Title: "Unsafe .NET deserialization", Description: "BinaryFormatter, SoapFormatter, NetDataContractSerializer, LosFormatter, or Newtonsoft TypeNameHandling.All/Auto allows RCE.",
			Remediation: "Use System.Text.Json with strongly typed DTOs and TypeNameHandling.None.", CWE: "CWE-502",
		}, reNetDeser),
		simpleRegexRule(model.RuleMeta{
			ID: "NET-002", Category: "sast",
			Languages: []model.Language{model.LangDotNet}, Severity: model.SevHigh,
			Title: ".NET SQL command string concatenation/interpolation", Description: "Concatenated SqlCommand or interpolated FromSqlRaw($\"...\") risks SQL injection.",
			Remediation: "Use SqlParameter or FromSqlInterpolated().", CWE: "CWE-89",
		}, reNetSQL),
		simpleRegexRule(model.RuleMeta{
			ID: "NET-003", Category: "sast",
			Languages: []model.Language{model.LangDotNet}, Severity: model.SevHigh,
			Title: ".NET Process.Start with shell or interpolated args", Description: "UseShellExecute=true or interpolated Process.Start arguments enable command injection.",
			Remediation: "Set UseShellExecute=false and populate ProcessStartInfo.ArgumentList.", CWE: "CWE-78",
		}, reNetProcess),
		lineRule{
			meta: model.RuleMeta{
				ID: "NET-004", Category: "web",
				Languages: []model.Language{model.LangDotNet}, Severity: model.SevHigh,
				Title: "Razor @Html.Raw XSS or POST missing ValidateAntiForgeryToken", Description: "@Html.Raw bypasses HTML encoding; cookie-based MVC POST actions require [ValidateAntiForgeryToken].",
				Remediation: "Remove @Html.Raw (or sanitize) and decorate MVC POST actions with [ValidateAntiForgeryToken].", CWE: "CWE-79",
			},
			check: func(sc *ScanContext, file walker.FileEntry, lines []string) []model.Finding {
				var out []model.Finding
				full := string(file.Content)
				for i, line := range lines {
					if IsCommentLine(line, file.Language) {
						continue
					}
					if reNetHtmlRaw.MatchString(line) {
						out = append(out, makeFinding(netMeta("NET-004"), file, i+1, line, "Razor @Html.Raw bypasses output encoding."))
					}
					if reNetPostAttr.MatchString(line) && !strings.Contains(full, "[ApiController]") {
						win := SurroundingWindow(lines, i, 2, 2)
						if !strings.Contains(win, "ValidateAntiForgeryToken") {
							out = append(out, makeFinding(netMeta("NET-004"), file, i+1, line, "MVC [HttpPost] action missing [ValidateAntiForgeryToken]."))
						}
					}
				}
				return out
			},
		},
		simpleRegexRule(model.RuleMeta{
			ID: "NET-005", Category: "crypto",
			Languages: []model.Language{model.LangDotNet}, Severity: model.SevHigh,
			Title: ".NET TLS certificate validation bypassed", Description: "ServerCertificateCustomValidationCallback unconditionally returning true disables TLS verification.",
			Remediation: "Remove certificate bypass callbacks and trust the proper root CA.", CWE: "CWE-295",
		}, reNetCertCB),
	}
}

var netMetaCache = map[string]model.RuleMeta{
	"NET-004": {ID: "NET-004", Category: "web", Languages: []model.Language{model.LangDotNet}, Severity: model.SevHigh, Title: "Razor @Html.Raw XSS or POST missing ValidateAntiForgeryToken", Description: "@Html.Raw bypasses HTML encoding; cookie-based MVC POST actions require [ValidateAntiForgeryToken].", Remediation: "Remove @Html.Raw (or sanitize) and decorate MVC POST actions with [ValidateAntiForgeryToken].", CWE: "CWE-79"},
}

func netMeta(id string) model.RuleMeta { return netMetaCache[id] }
