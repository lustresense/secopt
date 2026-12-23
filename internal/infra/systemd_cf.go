package infra

import (
	"strings"

	"github.com/lustresense/secopt/internal/model"
	"github.com/lustresense/secopt/internal/walker"
)

// SystemdCFRuleMetas returns metadata for INF-SYS-001..INF-SYS-005.
func SystemdCFRuleMetas() []model.RuleMeta {
	return []model.RuleMeta{
		{ID: "INF-SYS-001", Category: "infra", Languages: []model.Language{model.LangInfra}, Severity: model.SevHigh, Title: "systemd unit runs as root or binds 0.0.0.0", Description: "Service unit omits non-root User= or exposes listener on 0.0.0.0 instead of 127.0.0.1.", Remediation: "Set a dedicated non-root User= and bind service to 127.0.0.1:<port>.", CWE: "CWE-250"},
		{ID: "INF-SYS-002", Category: "infra", Languages: []model.Language{model.LangInfra}, Severity: model.SevMedium, Title: "systemd unit missing sandbox hardening directives", Description: "Unit lacks NoNewPrivileges=true, ProtectSystem=strict, PrivateTmp=true, or MemoryMax=.", Remediation: "Enable systemd sandboxing directives (NoNewPrivileges, ProtectSystem=strict, PrivateTmp, MemoryMax).", CWE: "CWE-250"},
		{ID: "INF-SYS-003", Category: "infra", Languages: []model.Language{model.LangInfra}, Severity: model.SevHigh, Title: "cloudflared config uses https://127.0.0.1 or lacks 404 catch-all", Description: "Local plain-HTTP origin should use http://127.0.0.1 and end ingress rules with http_status:404.", Remediation: "Switch local origin to http://127.0.0.1:<port> and append - service: http_status:404.", CWE: "CWE-16"},
		{ID: "INF-SYS-004", Category: "infra", Languages: []model.Language{model.LangInfra}, Severity: model.SevCritical, Title: "SQLite backup script omits pb_data/storage uploads", Description: "Backing up only data.db loses uploaded media files in pb_data/storage/ (Blueprint Pitfall #8).", Remediation: "Run sqlite3 .backup AND archive pb_data/storage/ into the encrypted offsite tarball.", CWE: "CWE-522"},
		{ID: "INF-SYS-005", Category: "infra", Languages: []model.Language{model.LangInfra}, Severity: model.SevMedium, Title: "Backup script uses chmod 600 data.db or lacks set -euo pipefail", Description: "chmod 600 data.db ignores WAL/SHM sidecars; missing set -euo pipefail hides failed backups.", Remediation: "Use chmod 700 on the data directory and start bash scripts with set -euo pipefail.", CWE: "CWE-732"},
	}
}

func auditSystemdCFBackup(file walker.FileEntry) []model.Finding {
	if file.IsBinary || file.IsTooLarge || len(file.Content) == 0 {
		return nil
	}
	base := strings.ToLower(file.Base)
	if strings.HasSuffix(base, ".service") {
		return auditSystemd(file)
	}
	if strings.Contains(base, "cloudflared") && (file.Ext == ".yml" || file.Ext == ".yaml") {
		return auditCloudflared(file)
	}
	if strings.Contains(base, "backup") && (file.Ext == ".sh" || file.Ext == ".bash") {
		return auditBackupScript(file)
	}
	return nil
}

func auditSystemd(file walker.FileEntry) []model.Finding {
	text := string(file.Content)
	lower := strings.ToLower(text)
	metas := metaMap(SystemdCFRuleMetas())
	var out []model.Finding

	hasUser := false
	for _, raw := range strings.Split(text, "\n") {
		t := strings.TrimSpace(raw)
		if strings.HasPrefix(t, "#") {
			continue
		}
		if strings.HasPrefix(t, "User=") {
			u := strings.ToLower(strings.TrimSpace(t[5:]))
			if u != "" && u != "root" {
				hasUser = true
			}
		}
		if strings.Contains(t, "0.0.0.0:") {
			out = append(out, infFinding(metas["INF-SYS-001"], file, 1, t, "systemd service binds 0.0.0.0 instead of 127.0.0.1."))
		}
	}
	if !hasUser {
		out = append(out, infFinding(metas["INF-SYS-001"], file, 1, "User= missing or root", ""))
	}

	var missing []string
	for _, dir := range []struct{ key, name string }{
		{"nonewprivileges=true", "NoNewPrivileges=true"},
		{"protectsystem=strict", "ProtectSystem=strict"},
		{"privatetmp=true", "PrivateTmp=true"},
		{"memorymax=", "MemoryMax="},
	} {
		if !strings.Contains(lower, dir.key) {
			missing = append(missing, dir.name)
		}
	}
	if len(missing) > 0 {
		out = append(out, infFinding(metas["INF-SYS-002"], file, 1, strings.Join(missing, ", "), "Missing systemd hardening: "+strings.Join(missing, ", ")))
	}
	return out
}

func auditCloudflared(file walker.FileEntry) []model.Finding {
	text := string(file.Content)
	lower := strings.ToLower(text)
	metas := metaMap(SystemdCFRuleMetas())
	var out []model.Finding

	if strings.Contains(lower, "https://127.0.0.1") || strings.Contains(lower, "https://localhost") {
		out = append(out, infFinding(metas["INF-SYS-003"], file, 1, "https://127.0.0.1", "cloudflared ingress uses https:// for local loopback origin."))
	}
	if !strings.Contains(lower, "http_status:404") {
		out = append(out, infFinding(metas["INF-SYS-003"], file, 1, "http_status:404 missing", "cloudflared ingress missing catch-all http_status:404 rule."))
	}
	return out
}

func auditBackupScript(file walker.FileEntry) []model.Finding {
	text := string(file.Content)
	lower := strings.ToLower(text)
	metas := metaMap(SystemdCFRuleMetas())
	var out []model.Finding

	if (strings.Contains(lower, "data.db") || strings.Contains(lower, "sqlite")) && !strings.Contains(lower, "storage") {
		out = append(out, infFinding(metas["INF-SYS-004"], file, 1, "data.db backup without storage/", ""))
	}
	for i, raw := range strings.Split(text, "\n") {
		t := strings.TrimSpace(raw)
		if t == "" || strings.HasPrefix(t, "#") {
			continue
		}
		tl := strings.ToLower(t)
		if strings.Contains(tl, "chmod 600") && strings.Contains(tl, "data.db") {
			out = append(out, infFinding(metas["INF-SYS-005"], file, i+1, t, "chmod 600 on data.db alone skips SQLite WAL/SHM sidecars; use chmod 700 pb_data."))
			break
		}
	}
	if !strings.Contains(lower, "set -euo pipefail") {
		out = append(out, infFinding(metas["INF-SYS-005"], file, 1, "set -euo pipefail missing", "Backup script should start with set -euo pipefail."))
	}
	return out
}
