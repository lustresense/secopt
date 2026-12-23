package rules

import (
	"regexp"
	"strings"

	"github.com/lustresense/secopt/internal/model"
	"github.com/lustresense/secopt/internal/walker"
)

var (
	reJVMDeser    = regexp.MustCompile(`\b(?:ObjectInputStream|XMLDecoder|XStream)\b.*(?:readObject|readObjectUnshared|fromXML)|\b(?:enableDefaultTyping|activateDefaultTyping)\s*\(`)
	reJVMExecSQL  = regexp.MustCompile(`Runtime\.getRuntime\(\)\.exec\s*\(|new\s+ProcessBuilder\s*\([^)]*\+|executeQuery\s*\(\s*"[^"]*"\s*\+`)
	reJVMXXE      = regexp.MustCompile(`\b(?:DocumentBuilderFactory|SAXParserFactory|XMLInputFactory)\.(?:newInstance)\s*\(`)
	reJVMSpring   = regexp.MustCompile(`\.csrf\s*\(\s*\)\s*\.disable\s*\(|SpelExpressionParser\b.*parseExpression\s*\(`)
	reJVMTrustAll = regexp.MustCompile(`implements\s+X509TrustManager|implements\s+HostnameVerifier`)
	reJVMAndroid  = regexp.MustCompile(`setJavaScriptEnabled\s*\(\s*true\s*\)|android:usesCleartextTraffic\s*=\s*"true"|android:debuggable\s*=\s*"true"|\bMODE_WORLD_READABLE\b`)
)

func jvmRules() []Rule {
	return []Rule{
		simpleRegexRule(model.RuleMeta{
			ID: "JVM-001", Category: "sast",
			Languages: []model.Language{model.LangJVM}, Severity: model.SevCritical,
			Title: "Unsafe JVM deserialization", Description: "ObjectInputStream/XMLDecoder/XStream or Jackson default typing enables deserialization RCE.",
			Remediation: "Use JSON with strict DTO classes and ObjectInputFilter/safe allowlists.", CWE: "CWE-502",
		}, reJVMDeser),
		simpleRegexRule(model.RuleMeta{
			ID: "JVM-002", Category: "sast",
			Languages: []model.Language{model.LangJVM}, Severity: model.SevHigh,
			Title: "JVM command execution or JDBC SQL concatenation", Description: "Runtime.exec, concatenated ProcessBuilder, or Statement.executeQuery with + risks injection.",
			Remediation: "Use PreparedStatement placeholders and explicit ProcessBuilder argument lists.", CWE: "CWE-89",
		}, reJVMExecSQL),
		lineRule{
			meta: model.RuleMeta{
				ID: "JVM-003", Category: "sast",
				Languages: []model.Language{model.LangJVM}, Severity: model.SevHigh,
				Title: "JVM XML parser missing XXE protection", Description: "DocumentBuilderFactory/SAXParserFactory/XMLInputFactory initialized without disallow-doctype-decl.",
				Remediation: "Enable feature http://apache.org/xml/features/disallow-doctype-decl = true.", CWE: "CWE-611",
			},
			check: func(sc *ScanContext, file walker.FileEntry, lines []string) []model.Finding {
				full := string(file.Content)
				if strings.Contains(full, "disallow-doctype-decl") {
					return nil
				}
				var out []model.Finding
				for i, line := range lines {
					if IsCommentLine(line, file.Language) {
						continue
					}
					if reJVMXXE.MatchString(line) {
						out = append(out, makeFinding(jvmMeta("JVM-003"), file, i+1, line, ""))
					}
				}
				return out
			},
		},
		simpleRegexRule(model.RuleMeta{
			ID: "JVM-004", Category: "web",
			Languages: []model.Language{model.LangJVM}, Severity: model.SevHigh,
			Title: "Spring CSRF disabled or SpEL injection", Description: "Disabling CSRF protection or parsing untrusted SpEL expressions compromises web endpoints.",
			Remediation: "Keep CSRF enabled for cookie-authenticated apps and use SimpleEvaluationContext for expressions.", CWE: "CWE-352",
		}, reJVMSpring),
		lineRule{
			meta: model.RuleMeta{
				ID: "JVM-005", Category: "crypto",
				Languages: []model.Language{model.LangJVM}, Severity: model.SevHigh,
				Title: "Trust-all X509TrustManager or HostnameVerifier", Description: "Custom TLS manager/verifier that accepts all certificates or returns true disables TLS security.",
				Remediation: "Remove trust-all overrides and rely on standard JVM/platform CA validation.", CWE: "CWE-295",
			},
			check: func(sc *ScanContext, file walker.FileEntry, lines []string) []model.Finding {
				full := string(file.Content)
				var out []model.Finding
				for i, line := range lines {
					if IsCommentLine(line, file.Language) {
						continue
					}
					if reJVMTrustAll.MatchString(line) && (strings.Contains(full, "return true") || strings.Contains(full, "checkServerTrusted")) {
						out = append(out, makeFinding(jvmMeta("JVM-005"), file, i+1, line, ""))
					}
				}
				return out
			},
		},
		lineRule{
			meta: model.RuleMeta{
				ID: "JVM-006", Category: "web",
				Languages: []model.Language{model.LangJVM, model.LangUniversal}, Severity: model.SevHigh,
				Title: "Insecure Android WebView/Manifest setting", Description: "WebView JS bridge, cleartext traffic, debuggable=true, or MODE_WORLD_READABLE weakens mobile app security.",
				Remediation: "Restrict cleartext traffic/debuggable flags and remove exposed addJavascriptInterface bridges.", CWE: "CWE-276",
			},
			check: func(sc *ScanContext, file walker.FileEntry, lines []string) []model.Finding {
				isManifest := strings.EqualFold(file.Base, "AndroidManifest.xml")
				if file.Language != model.LangJVM && !isManifest && !sc.SnippetMode {
					return nil
				}
				full := string(file.Content)
				var out []model.Finding
				for i, line := range lines {
					if IsCommentLine(line, file.Language) {
						continue
					}
					if reJVMAndroid.MatchString(line) {
						if strings.Contains(line, "setJavaScriptEnabled") && !strings.Contains(full, "addJavascriptInterface") {
							continue
						}
						out = append(out, makeFinding(jvmMeta("JVM-006"), file, i+1, line, ""))
					}
				}
				return out
			},
		},
	}
}

var jvmMetaCache = map[string]model.RuleMeta{
	"JVM-003": {ID: "JVM-003", Category: "sast", Languages: []model.Language{model.LangJVM}, Severity: model.SevHigh, Title: "JVM XML parser missing XXE protection", Description: "DocumentBuilderFactory/SAXParserFactory/XMLInputFactory initialized without disallow-doctype-decl.", Remediation: "Enable feature http://apache.org/xml/features/disallow-doctype-decl = true.", CWE: "CWE-611"},
	"JVM-005": {ID: "JVM-005", Category: "crypto", Languages: []model.Language{model.LangJVM}, Severity: model.SevHigh, Title: "Trust-all X509TrustManager or HostnameVerifier", Description: "Custom TLS manager/verifier that accepts all certificates or returns true disables TLS security.", Remediation: "Remove trust-all overrides and rely on standard JVM/platform CA validation.", CWE: "CWE-295"},
	"JVM-006": {ID: "JVM-006", Category: "web", Languages: []model.Language{model.LangJVM, model.LangUniversal}, Severity: model.SevHigh, Title: "Insecure Android WebView/Manifest setting", Description: "WebView JS bridge, cleartext traffic, debuggable=true, or MODE_WORLD_READABLE weakens mobile app security.", Remediation: "Restrict cleartext traffic/debuggable flags and remove exposed addJavascriptInterface bridges.", CWE: "CWE-276"},
}

func jvmMeta(id string) model.RuleMeta { return jvmMetaCache[id] }
