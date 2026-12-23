package rules

import (
	"regexp"
	"strings"

	"github.com/lustresense/secopt/internal/model"
	"github.com/lustresense/secopt/internal/walker"
)

var (
	reCPPUnbounded = regexp.MustCompile(`\b(?:gets|strcpy|strcat|sprintf|vsprintf)\s*\(|\bscanf\s*\(\s*"%s"`)
	reCPPFormatStr = regexp.MustCompile(`\b(?:printf|fprintf|syslog)\s*\(([^,;\n)]+)(?:,\s*([^,;\n)]+))?`)
	reCPPExec      = regexp.MustCompile(`\b(?:system|popen)\s*\(`)
	reCPPTempRand  = regexp.MustCompile(`\b(?:mktemp|tmpnam)\s*\(`)
	reCPPMallocMul = regexp.MustCompile(`\bmalloc\s*\([^)]*\*[^)]*\)|\bmemcpy\s*\([^,]+,[^,]+,\s*-\w+`)
)

func cppRules() []Rule {
	return []Rule{
		simpleRegexRule(model.RuleMeta{
			ID: "CPP-001", Category: "sast",
			Languages: []model.Language{model.LangCPP}, Severity: model.SevCritical,
			Title: "Unbounded C/C++ buffer function", Description: "gets/strcpy/strcat/sprintf/vsprintf/scanf(\"%s\") allow stack/heap buffer overflows.",
			Remediation: "Use fgets, strncpy/strlcpy, strncat, snprintf, or std::string.", CWE: "CWE-120",
		}, reCPPUnbounded),
		lineRule{
			meta: model.RuleMeta{
				ID: "CPP-002", Category: "sast",
				Languages: []model.Language{model.LangCPP}, Severity: model.SevHigh,
				Title: "Potential format string vulnerability", Description: "printf/fprintf/syslog called with non-literal format string.",
				Remediation: "Always pass a constant literal format string such as printf(\"%s\", msg).", CWE: "CWE-134",
			},
			check: func(sc *ScanContext, file walker.FileEntry, lines []string) []model.Finding {
				var out []model.Finding
				for i, line := range lines {
					if IsCommentLine(line, file.Language) {
						continue
					}
					m := reCPPFormatStr.FindStringSubmatch(line)
					if len(m) < 2 {
						continue
					}
					fmtArg := strings.TrimSpace(m[1])
					if strings.Contains(line, "fprintf(") || strings.Contains(line, "syslog(") {
						if len(m) < 3 || strings.TrimSpace(m[2]) == "" {
							continue
						}
						fmtArg = strings.TrimSpace(m[2])
					}
					if !strings.HasPrefix(fmtArg, `"`) {
						out = append(out, makeFinding(cppMeta("CPP-002"), file, i+1, line, ""))
					}
				}
				return out
			},
		},
		lineRule{
			meta: model.RuleMeta{
				ID: "CPP-003", Category: "sast",
				Languages: []model.Language{model.LangCPP}, Severity: model.SevHigh,
				Title: "C/C++ shell command execution", Description: "system()/popen() with dynamic arguments enables command injection.",
				Remediation: "Use execve/posix_spawn with explicit argument vector.", CWE: "CWE-78",
			},
			check: func(sc *ScanContext, file walker.FileEntry, lines []string) []model.Finding {
				var out []model.Finding
				for i, line := range lines {
					if IsCommentLine(line, file.Language) {
						continue
					}
					if reCPPExec.MatchString(line) && !reStaticSingleCall.MatchString(line) {
						out = append(out, makeFinding(cppMeta("CPP-003"), file, i+1, line, ""))
					}
				}
				return out
			},
		},
		simpleRegexRule(model.RuleMeta{
			ID: "CPP-004", Category: "sast",
			Languages: []model.Language{model.LangCPP}, Severity: model.SevMedium,
			Title: "Insecure C/C++ temp file API (mktemp/tmpnam)", Description: "mktemp()/tmpnam() suffer from TOCTOU race conditions.",
			Remediation: "Use mkstemp() with O_EXCL.", CWE: "CWE-377",
		}, reCPPTempRand),
		simpleRegexRule(model.RuleMeta{
			ID: "CPP-005", Category: "sast",
			Languages: []model.Language{model.LangCPP}, Severity: model.SevMedium,
			Title: "Potential integer overflow in malloc(a * b) or signed memcpy length", Description: "Unchecked multiplication inside malloc() can wrap around and under-allocate.",
			Remediation: "Use calloc(count, size) or verify count <= SIZE_MAX / size before allocating.", CWE: "CWE-190",
		}, reCPPMallocMul),
	}
}

var cppMetaCache = map[string]model.RuleMeta{
	"CPP-002": {ID: "CPP-002", Category: "sast", Languages: []model.Language{model.LangCPP}, Severity: model.SevHigh, Title: "Potential format string vulnerability", Description: "printf/fprintf/syslog called with non-literal format string.", Remediation: "Always pass a constant literal format string such as printf(\"%s\", msg).", CWE: "CWE-134"},
	"CPP-003": {ID: "CPP-003", Category: "sast", Languages: []model.Language{model.LangCPP}, Severity: model.SevHigh, Title: "C/C++ shell command execution", Description: "system()/popen() with dynamic arguments enables command injection.", Remediation: "Use execve/posix_spawn with explicit argument vector.", CWE: "CWE-78"},
}

func cppMeta(id string) model.RuleMeta { return cppMetaCache[id] }
