package report

import (
	"fmt"
	"os"
	"sort"
	"strings"

	"github.com/lustresense/secopt/internal/model"
)

// RenderText produces a compact human-readable report honoring NO_COLOR and --no-color.
func RenderText(r model.Report, noColor bool) string {
	useColor := !noColor && os.Getenv("NO_COLOR") == "" && os.Getenv("SECOPT_NO_COLOR") != "1" && isStdoutTTY()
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
		if r.Profile.TotalFiles == 0 {
			b.WriteString("Warning: 0 files scanned (directory empty or all files ignored).\n")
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

func isStdoutTTY() bool {
	fi, err := os.Stdout.Stat()
	if err != nil {
		return false
	}
	return (fi.Mode() & os.ModeCharDevice) != 0
}

// RenderTextGrouped groups findings by RuleID to prevent false-positive storms from flooding terminals.
func RenderTextGrouped(r model.Report, noColor bool) string {
	useColor := !noColor && os.Getenv("NO_COLOR") == "" && os.Getenv("SECOPT_NO_COLOR") != "1" && isStdoutTTY()
	color := func(code, s string) string {
		if !useColor {
			return s
		}
		return "\x1b[" + code + "m" + s + "\x1b[0m"
	}
	if len(r.Findings) == 0 {
		return RenderText(r, noColor)
	}
	type ruleGroup struct {
		ruleID      string
		severity    model.Severity
		title       string
		remediation string
		locations   []string
	}
	gm := map[string]*ruleGroup{}
	for _, f := range r.Findings {
		g, ok := gm[f.RuleID]
		if !ok {
			g = &ruleGroup{ruleID: f.RuleID, severity: f.Severity, title: f.Title, remediation: f.Remediation}
			gm[f.RuleID] = g
		} else if model.SeverityRank(f.Severity) > model.SeverityRank(g.severity) {
			g.severity = f.Severity
		}
		loc := f.File
		if f.Line > 0 {
			loc = fmt.Sprintf("%s:%d", f.File, f.Line)
		}
		g.locations = append(g.locations, loc)
	}
	groups := make([]*ruleGroup, 0, len(gm))
	for _, g := range gm {
		sort.Strings(g.locations)
		groups = append(groups, g)
	}
	sort.Slice(groups, func(i, j int) bool {
		ri, rj := model.SeverityRank(groups[i].severity), model.SeverityRank(groups[j].severity)
		if ri != rj {
			return ri > rj
		}
		if len(groups[i].locations) != len(groups[j].locations) {
			return len(groups[i].locations) > len(groups[j].locations)
		}
		return groups[i].ruleID < groups[j].ruleID
	})
	var b strings.Builder
	b.WriteString(color("1;36", fmt.Sprintf("%s v%s (%s) — %s (grouped)", model.BrandTitle, r.ToolVersion, r.Author, r.Command)))
	b.WriteString(fmt.Sprintf(" [%dms]\nTarget: %s\n\n", r.DurationMs, r.Target))
	for _, g := range groups {
		sev := strings.ToUpper(string(g.severity))
		b.WriteString(fmt.Sprintf("  [%s] [%s] %s (%d)\n", sev, g.ruleID, g.title, len(g.locations)))
		limit := len(g.locations)
		if limit > 8 {
			limit = 8
		}
		for _, loc := range g.locations[:limit] {
			b.WriteString(fmt.Sprintf("    - %s\n", loc))
		}
		if len(g.locations) > limit {
			b.WriteString(fmt.Sprintf("    - ... and %d more\n", len(g.locations)-limit))
		}
		if g.remediation != "" {
			b.WriteString(fmt.Sprintf("    -> %s\n", g.remediation))
		}
	}
	b.WriteString(fmt.Sprintf("\nSummary: total=%d critical=%d high=%d medium=%d low=%d info=%d fixable=%d | rules=%d | exit=%d\n",
		r.Summary.Total, r.Summary.Critical, r.Summary.High, r.Summary.Medium, r.Summary.Low, r.Summary.Info, r.Summary.Fixable, len(groups), r.ExitCode))
	return b.String()
}
