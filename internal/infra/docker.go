package infra

import (
	"regexp"
	"strings"

	"github.com/lustresense/secopt/internal/model"
	"github.com/lustresense/secopt/internal/walker"
)

var (
	reDockerFromLatest = regexp.MustCompile(`(?i)^\s*FROM\s+[^\s:@]+(?::latest)?(?:\s+AS\s+\S+)?\s*$`)
	reDockerSecretEnv  = regexp.MustCompile(`(?i)^\s*(?:ENV|ARG)\s+[A-Z0-9_]*(?:PASSWORD|PASSWD|SECRET|TOKEN|API_KEY|PRIVATE_KEY)[A-Z0-9_]*\s*[= ]\s*[^\s$]`)
	reComposeDBPort    = regexp.MustCompile(`^\s*-\s*["']?(?:0\.0\.0\.0:)?(5432|3306|27017|6379):`)
)

// DockerRuleMetas returns metadata for INF-DOC-001..INF-DOC-004.
func DockerRuleMetas() []model.RuleMeta {
	return []model.RuleMeta{
		{ID: "INF-DOC-001", Category: "infra", Languages: []model.Language{model.LangShellCI}, Severity: model.SevHigh, Title: "Dockerfile runs as root user", Description: "No non-root USER directive appears before CMD/ENTRYPOINT.", Remediation: "Create an unprivileged user and switch with USER nonroot before CMD/ENTRYPOINT.", CWE: "CWE-250"},
		{ID: "INF-DOC-002", Category: "infra", Languages: []model.Language{model.LangShellCI}, Severity: model.SevMedium, Title: "Dockerfile uses unpinned :latest image or ADD http://", Description: "Floating base tags or ADD from HTTP hurt reproducibility and supply-chain integrity.", Remediation: "Pin image tag + SHA-256 digest and use COPY or verified downloads.", CWE: "CWE-829"},
		{ID: "INF-DOC-003", Category: "infra", Languages: []model.Language{model.LangShellCI}, Severity: model.SevCritical, Title: "Dockerfile embeds secret in ENV or ARG", Description: "Secrets baked into Dockerfile ENV/ARG remain readable in image layers and history.", Remediation: "Inject secrets at runtime via env files, orchestrator secrets, or BuildKit secret mounts.", CWE: "CWE-798"},
		{ID: "INF-DOC-004", Category: "infra", Languages: []model.Language{model.LangShellCI}, Severity: model.SevCritical, Title: "docker-compose privileged, docker.sock mount, or public DB port", Description: "privileged: true, mounting docker.sock, or binding DB ports to 0.0.0.0 exposes host compromise.", Remediation: "Drop privileged mode, avoid docker.sock mounts, and bind DB ports to 127.0.0.1:.", CWE: "CWE-250"},
	}
}

func auditDocker(file walker.FileEntry) []model.Finding {
	base := strings.ToLower(file.Base)
	if file.IsBinary || file.IsTooLarge || len(file.Content) == 0 {
		return nil
	}
	if strings.HasPrefix(base, "dockerfile") {
		return auditDockerfile(file)
	}
	if strings.HasPrefix(base, "docker-compose") || base == "compose.yml" || base == "compose.yaml" {
		return auditCompose(file)
	}
	return nil
}

func auditDockerfile(file walker.FileEntry) []model.Finding {
	text := string(file.Content)
	lines := strings.Split(text, "\n")
	metas := metaMap(DockerRuleMetas())
	var out []model.Finding

	hasNonRootUser := false
	for i, raw := range lines {
		t := strings.TrimSpace(raw)
		if t == "" || strings.HasPrefix(t, "#") {
			continue
		}
		upper := strings.ToUpper(t)
		if strings.HasPrefix(upper, "USER ") {
			u := strings.ToLower(strings.TrimSpace(t[5:]))
			if u != "root" && u != "0" && u != "0:0" {
				hasNonRootUser = true
			}
		}
		if reDockerFromLatest.MatchString(t) && !strings.Contains(t, "@sha256:") && !strings.Contains(strings.ToLower(t), "scratch") {
			// Skip internal stage references like "FROM builder".
			parts := strings.Fields(t)
			if len(parts) >= 2 && (strings.Contains(parts[1], ":") || strings.Contains(parts[1], "/") || !isStageRef(lines[:i], parts[1])) {
				out = append(out, infFinding(metas["INF-DOC-002"], file, i+1, t, "Base image lacks pinned version/digest."))
			}
		}
		if strings.HasPrefix(upper, "ADD HTTP://") || strings.HasPrefix(upper, "ADD HTTPS://") {
			out = append(out, infFinding(metas["INF-DOC-002"], file, i+1, t, "ADD from remote URL used instead of verified download + COPY."))
		}
		if reDockerSecretEnv.MatchString(t) {
			out = append(out, infFinding(metas["INF-DOC-003"], file, i+1, strings.SplitN(t, "=", 2)[0]+"=[REDACTED]", ""))
		}
	}
	if !hasNonRootUser {
		out = append(out, infFinding(metas["INF-DOC-001"], file, 1, file.Base, ""))
	}
	return out
}

func isStageRef(prev []string, name string) bool {
	target := " AS " + strings.ToUpper(name)
	for _, l := range prev {
		if strings.Contains(strings.ToUpper(l), target) {
			return true
		}
	}
	return false
}

func auditCompose(file walker.FileEntry) []model.Finding {
	lines := strings.Split(string(file.Content), "\n")
	metas := metaMap(DockerRuleMetas())
	var out []model.Finding

	for i, raw := range lines {
		t := strings.TrimSpace(raw)
		if t == "" || strings.HasPrefix(t, "#") {
			continue
		}
		lower := strings.ToLower(t)
		if strings.Contains(lower, "privileged: true") || strings.Contains(lower, "privileged:true") {
			out = append(out, infFinding(metas["INF-DOC-004"], file, i+1, t, "Container runs with privileged: true."))
		}
		if strings.Contains(lower, "/var/run/docker.sock") {
			out = append(out, infFinding(metas["INF-DOC-004"], file, i+1, t, "Container mounts /var/run/docker.sock."))
		}
		if reComposeDBPort.MatchString(raw) && !strings.Contains(raw, "127.0.0.1:") {
			out = append(out, infFinding(metas["INF-DOC-004"], file, i+1, t, "Database port exposed without 127.0.0.1 loopback binding."))
		}
	}
	return out
}
