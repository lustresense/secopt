package report

import (
	"fmt"
	"os"
	"strings"

	"github.com/lustresense/secopt/internal/model"
)

// RenderText produces a compact human-readable report honoring NO_COLOR and --no-color.
func RenderText(r model.Report, noColor bool) string {
	useColor := !noColor && os.Getenv("NO_COLOR") == "" && os.Getenv("SECOPT_NO_COLOR") != "1"
	color := func(code, s string) string {
		if !useColor {
			return s
		}
		return "\x1b[" + code + "m" + s + "\x1b[0m"
	}

	var b strings.Builder
	b.WriteString(color("1;36", fmt.Sprintf("%s v%s (%s) — %s", model.BrandTitle, r.ToolVersion, r.Author, r.Command)))
	b.WriteString(fmt.Sprintf(" [%dms]\n", r.DurationMs))
	b.WriteString(fmt.Sprintf("Target: %s\n", r.Target))

	if r.Profile != nil {
		langs := make([]string, 0, len(r.Profile.Languages))
		for _, l := range r.Profile.Languages {
			langs = append(langs, string(l))
		}
		b.WriteString(fmt.Sprintf("Scale: %s | Monorepo: %t | Files: %d (tests: %d)\n",
			r.Profile.Scale, r.Profile.IsMonorepo, r.Profile.TotalFiles, r.Profile.TestFiles))
		b.WriteString(fmt.Sprintf("Languages: %s\n", emptyDash(strings.Join(langs, ", "))))
		b.WriteString(fmt.Sprintf("Frameworks: %s\n", emptyDash(strings.Join(r.Profile.Frameworks, ", "))))
		b.WriteString(fmt.Sprintf("Infra: %s\n", emptyDash(strings.Join(r.Profile.InfraStacks, ", "))))
		b.WriteString(fmt.Sprintf("Active Packs: %s\n", emptyDash(strings.Join(r.Profile.ActiveRulePacks, ", "))))
	}
	if r.RiskTier != "" {
		b.WriteString(fmt.Sprintf("Risk Tier: %s | Tampered: %t\n", r.RiskTier, r.Tampered))
	}

	if len(r.Findings) > 0 {
		b.WriteString("\nFindings:\n")
		for _, f := range r.Findings {
			sev := strings.ToUpper(string(f.Severity))
			switch f.Severity {
			case model.SevCritical:
				sev = color("1;31", sev)
			case model.SevHigh:
				sev = color("31", sev)
			case model.SevMedium:
				sev = color("33", sev)
			case model.SevLow:
				sev = color("36", sev)
			default:
				sev = color("90", sev)
			}
			loc := f.File
			if f.Line > 0 {
				loc = fmt.Sprintf("%s:%d", f.File, f.Line)
			}
			fixTag := ""
			if f.Fixable {
				fixTag = " [fixable]"
			}
			b.WriteString(fmt.Sprintf("  [%s] %s [%s]%s %s\n", sev, loc, f.RuleID, fixTag, f.Title))
			if f.Remediation != "" {
				b.WriteString(fmt.Sprintf("         -> %s\n", f.Remediation))
			}
		}
	} else {
		b.WriteString("\n" + color("32", "No security findings reported.") + "\n")
	}

	b.WriteString(fmt.Sprintf("\nSummary: total=%d critical=%d high=%d medium=%d low=%d info=%d fixable=%d | exit=%d\n",
		r.Summary.Total, r.Summary.Critical, r.Summary.High, r.Summary.Medium, r.Summary.Low, r.Summary.Info, r.Summary.Fixable, r.ExitCode))
	return b.String()
}

func emptyDash(s string) string {
	if s == "" {
		return "none"
	}
	return s
}
