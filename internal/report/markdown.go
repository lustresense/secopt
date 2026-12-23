package report

import (
	"fmt"
	"strings"

	"github.com/lustresense/secopt/internal/model"
)

// RenderMarkdown renders an executive audit report in GitHub Flavored Markdown.
func RenderMarkdown(r model.Report) string {
	var b strings.Builder
	b.WriteString(fmt.Sprintf("# %s Audit Report (`%s`)\n\n", model.BrandTitle, r.Command))
	b.WriteString(fmt.Sprintf("- **Tool:** `secopt` v%s by [%s](%s)\n", r.ToolVersion, r.Author, model.AuthorURL))
	b.WriteString(fmt.Sprintf("- **Target:** `%s`\n", r.Target))
	b.WriteString(fmt.Sprintf("- **Timestamp:** `%s` | **Duration:** `%d ms` | **Exit Code:** `%d`\n", r.Timestamp, r.DurationMs, r.ExitCode))
	if r.RiskTier != "" {
		b.WriteString(fmt.Sprintf("- **Risk Tier:** `%s` | **Tampered:** `%t`\n", r.RiskTier, r.Tampered))
	}

	b.WriteString("\n## Executive Summary\n\n")
	b.WriteString("| Total | Critical | High | Medium | Low | Info | Fixable |\n")
	b.WriteString("|---:|---:|---:|---:|---:|---:|---:|\n")
	b.WriteString(fmt.Sprintf("| %d | %d | %d | %d | %d | %d | %d |\n",
		r.Summary.Total, r.Summary.Critical, r.Summary.High, r.Summary.Medium, r.Summary.Low, r.Summary.Info, r.Summary.Fixable))

	if r.Profile != nil {
		b.WriteString("\n## Calibrated Stack Profile\n\n")
		langs := make([]string, 0, len(r.Profile.Languages))
		for _, l := range r.Profile.Languages {
			langs = append(langs, string(l))
		}
		b.WriteString(fmt.Sprintf("- **Scale:** `%s` (Monorepo: `%t`)\n", r.Profile.Scale, r.Profile.IsMonorepo))
		b.WriteString(fmt.Sprintf("- **Languages:** %s\n", emptyDash(strings.Join(langs, ", "))))
		b.WriteString(fmt.Sprintf("- **Frameworks:** %s\n", emptyDash(strings.Join(r.Profile.Frameworks, ", "))))
		b.WriteString(fmt.Sprintf("- **Infra:** %s\n", emptyDash(strings.Join(r.Profile.InfraStacks, ", "))))

		b.WriteString("\n### Anti-Overengineering Matrix\n\n")
		writeBullet := func(title string, items []string) {
			if len(items) == 0 {
				return
			}
			b.WriteString("**" + title + ":**\n")
			for _, it := range items {
				b.WriteString("- " + it + "\n")
			}
			b.WriteString("\n")
		}
		writeBullet("Auto by Stack", r.Profile.Advice.AutoByStack)
		writeBullet("Must Handle Manually", r.Profile.Advice.MustManual)
		writeBullet("Optional Enhancements", r.Profile.Advice.Optional)
		writeBullet("Skip Bloat", r.Profile.Advice.SkipBloat)
	}

	b.WriteString("## Findings\n\n")
	if len(r.Findings) == 0 {
		b.WriteString("No findings reported.\n")
		return b.String()
	}
	b.WriteString("| Severity | Rule | Location | Title | Remediation |\n")
	b.WriteString("|---|---|---|---|---|\n")
	for _, f := range r.Findings {
		loc := f.File
		if f.Line > 0 {
			loc = fmt.Sprintf("%s:%d", f.File, f.Line)
		}
		b.WriteString(fmt.Sprintf("| %s | `%s` | `%s` | %s | %s |\n",
			strings.ToUpper(string(f.Severity)), f.RuleID, loc, escapePipe(f.Title), escapePipe(f.Remediation)))
	}
	return b.String()
}

func escapePipe(s string) string {
	return strings.ReplaceAll(s, "|", "\\|")
}
