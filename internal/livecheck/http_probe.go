package livecheck

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
	"syscall"
	"time"

	"github.com/lustresense/secopt/internal/model"
)

// Options configures live HTTP/TLS/DNS security probes.
type Options struct {
	TargetURL      string
	HealthPath     string
	OGPath         string
	MediaPath      string
	AdminPath      string
	ExpectCFAccess bool
	SkipDNS        bool
	SkipHealth     bool
	StrictWAF      bool
	AllowPrivate   bool         // allow probing loopback/private/link-local/metadata IPs
	ConfirmTarget  bool         // enable probing sensitive paths (/_/, /.env, /.git/HEAD)
	DNSServer      string
	HTTPClient     *http.Client // optional override for httptest
}

// LiveRuleMetas returns metadata for LIVE-HTTP-001..009, LIVE-TLS-001..002, LIVE-DNS-001..003.
func LiveRuleMetas() []model.RuleMeta {
	return []model.RuleMeta{
		{ID: "LIVE-HTTP-001", Category: "live", Languages: []model.Language{model.LangInfra}, Severity: model.SevHigh, Title: "Live health endpoint failed", Description: "GET health path did not return HTTP 200.", Remediation: "Check backend service availability and reverse proxy routing.", CWE: "CWE-400"},
		{ID: "LIVE-HTTP-002", Category: "live", Languages: []model.Language{model.LangInfra}, Severity: model.SevHigh, Title: "Live response missing core security headers", Description: "Missing HSTS, CSP, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy, or COOP.", Remediation: "Configure hardened headers at reverse proxy or edge.", CWE: "CWE-693"},
		{ID: "LIVE-HTTP-003", Category: "live", Languages: []model.Language{model.LangInfra}, Severity: model.SevMedium, Title: "Live response exposes server fingerprinting header", Description: "Server reveals version/software (nginx/1.x, Apache, Caddy) or X-Powered-By.", Remediation: "Strip Server and X-Powered-By headers (Server: cloudflare is normal on proxied edge).", CWE: "CWE-200"},
		{ID: "LIVE-HTTP-004", Category: "live", Languages: []model.Language{model.LangInfra}, Severity: model.SevCritical, Title: "PocketBase superuser UI /_/ exposed publicly", Description: "GET /_/ did not return 404 or 403.", Remediation: "Block /_/* with HTTP 404 at Caddy/Nginx/Cloudflare.", CWE: "CWE-200"},
		{ID: "LIVE-HTTP-005", Category: "live", Languages: []model.Language{model.LangInfra}, Severity: model.SevCritical, Title: "Sensitive dotfile (/.env or /.git/HEAD) exposed", Description: "Publicly reachable .env or .git/HEAD leaks secrets or repository metadata.", Remediation: "Return 404/403 for /.env* and /.git* paths at proxy.", CWE: "CWE-538"},
		{ID: "LIVE-HTTP-006", Category: "live", Languages: []model.Language{model.LangInfra}, Severity: model.SevHigh, Title: "OG social preview blocked or CORP same-origin", Description: "GET /og-banner.png with external Referer failed or returned Cross-Origin-Resource-Policy: same-origin.", Remediation: "Exclude /og-banner.png from hotlink block and set Cross-Origin-Resource-Policy: cross-origin.", CWE: "CWE-16"},
		{ID: "LIVE-HTTP-007", Category: "live", Languages: []model.Language{model.LangInfra}, Severity: model.SevMedium, Title: "Media path hotlink protection missing", Description: "External Referer was not blocked (HTTP 403) on configured --media-path.", Remediation: "Enforce Referer check returning 403 on protected /media/* assets.", CWE: "CWE-284"},
		{ID: "LIVE-HTTP-008", Category: "live", Languages: []model.Language{model.LangInfra}, Severity: model.SevHigh, Title: "Admin path lacks Zero Trust redirect or no-store cache", Description: "Admin path neither redirected to cloudflareaccess.com nor returned Cache-Control: no-store.", Remediation: "Protect /admin* with Cloudflare Access and Cache-Control: no-store.", CWE: "CWE-525"},
		{ID: "LIVE-HTTP-009", Category: "live", Languages: []model.Language{model.LangInfra}, Severity: model.SevLow, Title: "Site cloner User-Agent not blocked", Description: "HTTrack User-Agent received HTTP 200 rather than 403.", Remediation: "Optionally block known scraper/cloner User-Agents at WAF or proxy.", CWE: "CWE-200"},
		{ID: "LIVE-TLS-001", Category: "live", Languages: []model.Language{model.LangInfra}, Severity: model.SevHigh, Title: "TLS version below 1.2", Description: "Direct TLS handshake negotiated a protocol older than TLS 1.2.", Remediation: "Enforce TLS 1.2 or TLS 1.3 minimum on edge/origin.", CWE: "CWE-327"},
		{ID: "LIVE-TLS-002", Category: "live", Languages: []model.Language{model.LangInfra}, Severity: model.SevMedium, Title: "TLS certificate expired or expiring soon (< 14 days)", Description: "Leaf certificate NotAfter is expired or within 14 days of expiration.", Remediation: "Renew TLS certificate and verify automated ACME/Universal SSL renewal.", CWE: "CWE-298"},
		{ID: "LIVE-DNS-001", Category: "live", Languages: []model.Language{model.LangInfra}, Severity: model.SevMedium, Title: "DNS SPF TXT record missing", Description: "No v=spf1 record found on target domain.", Remediation: "Publish an SPF TXT record (e.g. v=spf1 -all if domain sends no email).", CWE: "CWE-290"},
		{ID: "LIVE-DNS-002", Category: "live", Languages: []model.Language{model.LangInfra}, Severity: model.SevMedium, Title: "DNS DMARC TXT record missing or weak", Description: "No v=DMARC1 record with p=quarantine or p=reject found on _dmarc.<domain>.", Remediation: "Publish _dmarc TXT record with p=quarantine or p=reject.", CWE: "CWE-290"},
		{ID: "LIVE-DNS-003", Category: "live", Languages: []model.Language{model.LangInfra}, Severity: model.SevHigh, Title: "DNS CAA lists digicert.com without Universal SSL CAs", Description: "CAA restricts issuance to digicert.com without letsencrypt.org, pki.goog, ssl.com, or sectigo.com (Blueprint Pitfall #10).", Remediation: "Update CAA records to include Cloudflare Universal SSL issuers (letsencrypt.org, pki.goog, ssl.com, sectigo.com).", CWE: "CWE-295"},
	}
}

// safeDialControl blocks connections to non-public IP ranges (loopback, RFC1918/ULA
// private, link-local/cloud metadata, multicast, unspecified) to mitigate SSRF.
// Pass --allow-private (Options.AllowPrivate = true) for local staging targets.
func safeDialControl(network, address string, _ syscall.RawConn) error {
	ap, err := netip.ParseAddrPort(address)
	if err != nil {
		return fmt.Errorf("livecheck: blocked dial to unparseable address %q (%s): %w", address, network, err)
	}
	if err := checkPublicAddr(ap.Addr()); err != nil {
		return err
	}
	return nil
}

var (
	blockedNonPublicPrefixes = []netip.Prefix{
		netip.MustParsePrefix("0.0.0.0/8"),       // RFC 1122 "this network"
		netip.MustParsePrefix("100.64.0.0/10"),   // RFC 6598 CGNAT / Tailscale
		netip.MustParsePrefix("192.0.0.0/24"),    // IETF protocol assignments
		netip.MustParsePrefix("192.0.2.0/24"),    // TEST-NET-1 documentation
		netip.MustParsePrefix("198.18.0.0/15"),   // benchmarking
		netip.MustParsePrefix("198.51.100.0/24"), // TEST-NET-2 documentation
		netip.MustParsePrefix("203.0.113.0/24"),  // TEST-NET-3 documentation
		netip.MustParsePrefix("240.0.0.0/4"),     // reserved / broadcast
		netip.MustParsePrefix("255.255.255.255/32"),
		netip.MustParsePrefix("2001:db8::/32"),   // IPv6 documentation
	}
	reEnvAssignment = regexp.MustCompile(`(?m)^[A-Za-z_][A-Za-z0-9_]*=`)
	reGitCommitSHA  = regexp.MustCompile(`^[0-9a-fA-F]{40}\b`)
)

func checkPublicAddr(addr netip.Addr) error {
	// Unmap IPv4-mapped IPv6 (e.g. ::ffff:127.0.0.1, ::ffff:169.254.169.254, ::ffff:100.64.0.1).
	addr = addr.Unmap()
	switch {
	case addr.IsUnspecified():
		return fmt.Errorf("livecheck: refusing to connect to unspecified address %s (pass --allow-private for local staging)", addr)
	case addr.IsLoopback():
		return fmt.Errorf("livecheck: refusing to connect to loopback address %s (pass --allow-private for local staging)", addr)
	case addr.IsPrivate():
		return fmt.Errorf("livecheck: refusing to connect to private address %s (pass --allow-private for local staging)", addr)
	case addr.IsLinkLocalUnicast(), addr.IsLinkLocalMulticast():
		return fmt.Errorf("livecheck: refusing to connect to link-local/metadata address %s (pass --allow-private for local staging)", addr)
	case addr.IsMulticast():
		return fmt.Errorf("livecheck: refusing to connect to multicast address %s (pass --allow-private for local staging)", addr)
	}
	for _, p := range blockedNonPublicPrefixes {
		if p.Contains(addr) {
			return fmt.Errorf("livecheck: refusing to connect to non-public/reserved address %s in %s (pass --allow-private for local staging)", addr, p)
		}
	}
	return nil
}

func isLikelyHTML(contentType, body string) bool {
	ct := strings.ToLower(contentType)
	if strings.Contains(ct, "text/html") || strings.Contains(ct, "application/xhtml+xml") {
		return true
	}
	trimmed := strings.ToLower(strings.TrimSpace(body))
	return strings.HasPrefix(trimmed, "<!doctype html") || strings.HasPrefix(trimmed, "<html")
}

// Run executes HTTP, TLS, and DNS verification probes against opts.TargetURL.
func Run(ctx context.Context, opts Options) ([]model.Finding, error) {
	u, err := url.Parse(strings.TrimSpace(opts.TargetURL))
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return nil, &url.Error{Op: "parse", URL: opts.TargetURL, Err: err}
	}
	base := strings.TrimRight(u.Scheme+"://"+u.Host, "/")
	if opts.HealthPath == "" {
		opts.HealthPath = "/api/health"
	}
	if opts.OGPath == "" {
		opts.OGPath = "/og-banner.png"
	}
	if opts.AdminPath == "" {
		opts.AdminPath = "/admin"
	}

	client := opts.HTTPClient
	if client == nil {
		dialer := &net.Dialer{
			Timeout:   8 * time.Second,
			KeepAlive: 30 * time.Second,
		}
		if !opts.AllowPrivate {
			dialer.Control = safeDialControl
		}
		client = &http.Client{
			Timeout: 10 * time.Second,
			Transport: &http.Transport{
				DialContext: dialer.DialContext,
				TLSClientConfig: &tls.Config{
					MinVersion:         tls.VersionTLS12,
					InsecureSkipVerify: false,
				},
			},
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
	}

	metas := metaByID(LiveRuleMetas())
	var findings []model.Finding

	doGet := func(fullURL string, headers map[string]string) (*http.Response, []byte, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, fullURL, nil)
		if err != nil {
			return nil, nil, err
		}
		for k, v := range headers {
			req.Header.Set(k, v)
		}
		resp, err := client.Do(req)
		if err != nil {
			return nil, nil, err
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return resp, body, nil
	}

	// LIVE-HTTP-001: Health
	if !opts.SkipHealth {
		resp, _, err := doGet(base+opts.HealthPath, nil)
		if err != nil {
			return nil, err
		}
		if resp.StatusCode != http.StatusOK {
			findings = append(findings, liveFinding(metas["LIVE-HTTP-001"], base+opts.HealthPath, resp.Status))
		}
	}

	// LIVE-HTTP-002 & LIVE-HTTP-003: Root headers & Server fingerprint
	rootResp, _, err := doGet(base+"/", nil)
	if err != nil {
		return nil, err
	}
	required := []struct {
		name  string
		match string
	}{
		{"Strict-Transport-Security", ""},
		{"Content-Security-Policy", ""},
		{"X-Frame-Options", ""},
		{"X-Content-Type-Options", "nosniff"},
		{"Referrer-Policy", ""},
		{"Permissions-Policy", ""},
		{"Cross-Origin-Opener-Policy", ""},
	}
	var missing []string
	for _, r := range required {
		val := rootResp.Header.Get(r.name)
		if val == "" || (r.match != "" && !strings.Contains(strings.ToLower(val), r.match)) {
			missing = append(missing, r.name)
		}
	}
	if len(missing) > 0 {
		f := liveFinding(metas["LIVE-HTTP-002"], base+"/", "missing: "+strings.Join(missing, ", "))
		f.Message = "Missing/invalid security headers on /: " + strings.Join(missing, ", ")
		findings = append(findings, f)
	}

	srv := strings.ToLower(strings.TrimSpace(rootResp.Header.Get("Server")))
	xpb := strings.TrimSpace(rootResp.Header.Get("X-Powered-By"))
	if (srv != "" && srv != "cloudflare") && (strings.Contains(srv, "/") || strings.Contains(srv, "nginx") || strings.Contains(srv, "apache") || strings.Contains(srv, "caddy")) {
		findings = append(findings, liveFinding(metas["LIVE-HTTP-003"], base+"/", "Server: "+rootResp.Header.Get("Server")))
	} else if xpb != "" {
		findings = append(findings, liveFinding(metas["LIVE-HTTP-003"], base+"/", "X-Powered-By: "+xpb))
	}

	// Sensitive probing paths (/_/, /.env, /.git/HEAD) require --confirm-target
	// unless a custom HTTPClient (e.g. httptest) is supplied.
	probeSensitive := opts.ConfirmTarget || opts.HTTPClient != nil
	if probeSensitive {
		// LIVE-HTTP-004: /_/
		if resp, _, err := doGet(base+"/_/", nil); err == nil {
			if resp.StatusCode != http.StatusNotFound && resp.StatusCode != http.StatusForbidden {
				findings = append(findings, liveFinding(metas["LIVE-HTTP-004"], base+"/_/", resp.Status))
			}
		}

		// LIVE-HTTP-005: /.env and /.git/HEAD (ignore SPA HTML 200 catch-alls)
		for _, sensitive := range []string{"/.env", "/.git/HEAD"} {
			if resp, body, err := doGet(base+sensitive, nil); err == nil {
				if resp.StatusCode != http.StatusOK {
					continue
				}
				bStr := string(body)
				if isLikelyHTML(resp.Header.Get("Content-Type"), bStr) {
					continue
				}
				trimmed := strings.TrimSpace(bStr)
				if (sensitive == "/.env" && reEnvAssignment.MatchString(bStr)) ||
					(sensitive == "/.git/HEAD" && (strings.Contains(trimmed, "ref:") || reGitCommitSHA.MatchString(trimmed))) {
					findings = append(findings, liveFinding(metas["LIVE-HTTP-005"], base+sensitive, resp.Status))
				}
			}
		}
	} else {
		f4 := liveFinding(metas["LIVE-HTTP-004"], base+"/_/", "skipped (pass --confirm-target to probe /_/)")
		f4.Severity = model.SevInfo
		f4.Title = "Sensitive path probe skipped: /_/"
		f4.Message = "Skipped probing /_/ because --confirm-target was not provided."
		findings = append(findings, f4)

		f5 := liveFinding(metas["LIVE-HTTP-005"], base+"/.env,/.git/HEAD", "skipped (pass --confirm-target to probe /.env and /.git/HEAD)")
		f5.Severity = model.SevInfo
		f5.Title = "Sensitive path probe skipped: /.env, /.git/HEAD"
		f5.Message = "Skipped probing /.env and /.git/HEAD because --confirm-target was not provided."
		findings = append(findings, f5)
	}

	// LIVE-HTTP-006: /og-banner.png with LinkedIn Referer
	if resp, _, err := doGet(base+opts.OGPath, map[string]string{"Referer": "https://www.linkedin.com/"}); err == nil {
		corp := strings.ToLower(strings.TrimSpace(resp.Header.Get("Cross-Origin-Resource-Policy")))
		if resp.StatusCode == http.StatusForbidden || corp == "same-origin" {
			findings = append(findings, liveFinding(metas["LIVE-HTTP-006"], base+opts.OGPath, resp.Status+" CORP="+corp))
		}
	}

	// LIVE-HTTP-007: optional --media-path hotlink check
	if opts.MediaPath != "" {
		if resp, _, err := doGet(base+opts.MediaPath, map[string]string{"Referer": "https://external-clone.example/"}); err == nil {
			if resp.StatusCode != http.StatusForbidden {
				findings = append(findings, liveFinding(metas["LIVE-HTTP-007"], base+opts.MediaPath, resp.Status))
			}
		}
	}

	// LIVE-HTTP-008: /admin
	if resp, _, err := doGet(base+opts.AdminPath, nil); err == nil {
		loc := strings.ToLower(resp.Header.Get("Location"))
		cc := strings.ToLower(resp.Header.Get("Cache-Control"))
		cfRedirect := (resp.StatusCode == http.StatusFound || resp.StatusCode == http.StatusTemporaryRedirect || resp.StatusCode == http.StatusMovedPermanently) && strings.Contains(loc, "cloudflareaccess.com")
		if opts.ExpectCFAccess && !cfRedirect {
			findings = append(findings, liveFinding(metas["LIVE-HTTP-008"], base+opts.AdminPath, resp.Status+" Location="+loc))
		} else if !cfRedirect && !strings.Contains(cc, "no-store") {
			findings = append(findings, liveFinding(metas["LIVE-HTTP-008"], base+opts.AdminPath, resp.Status+" Cache-Control="+cc))
		}
	}

	// LIVE-HTTP-009: HTTrack UA
	if resp, _, err := doGet(base+"/", map[string]string{"User-Agent": "HTTrack/3.49"}); err == nil {
		if resp.StatusCode != http.StatusForbidden {
			f := liveFinding(metas["LIVE-HTTP-009"], base+"/", resp.Status)
			if !opts.StrictWAF {
				f.Severity = model.SevInfo
			}
			findings = append(findings, f)
		}
	}

	// TLS probes (only for real https targets without custom test client skipping handshake).
	host := u.Hostname()
	if u.Scheme == "https" && opts.HTTPClient == nil {
		port := u.Port()
		if port == "" {
			port = "443"
		}
		findings = append(findings, probeTLS(net.JoinHostPort(host, port), host, opts.AllowPrivate, metas)...)
	}

	// DNS probes (skip for localhost/IP or --skip-dns).
	if !opts.SkipDNS && host != "localhost" && net.ParseIP(host) == nil {
		findings = append(findings, probeDNS(ctx, host, opts.DNSServer, metas)...)
	}

	return model.DeduplicateAndSort(findings), nil
}

func probeTLS(addr, serverName string, allowPrivate bool, metas map[string]model.RuleMeta) []model.Finding {
	dialer := &net.Dialer{Timeout: 8 * time.Second}
	if !allowPrivate {
		dialer.Control = safeDialControl
	}
	conn, err := tls.DialWithDialer(dialer, "tcp", addr, &tls.Config{
		ServerName:         serverName,
		MinVersion:         tls.VersionTLS12,
		InsecureSkipVerify: false,
	})
	if err != nil {
		return []model.Finding{liveFinding(metas["LIVE-TLS-001"], addr, err.Error())}
	}
	defer conn.Close()
	state := conn.ConnectionState()
	var out []model.Finding
	if state.Version < tls.VersionTLS12 {
		out = append(out, liveFinding(metas["LIVE-TLS-001"], addr, "negotiated TLS < 1.2"))
	}
	if len(state.PeerCertificates) > 0 {
		leaf := state.PeerCertificates[0]
		remaining := time.Until(leaf.NotAfter)
		if remaining <= 0 {
			f := liveFinding(metas["LIVE-TLS-002"], addr, "expired "+leaf.NotAfter.Format(time.RFC3339))
			f.Severity = model.SevCritical
			out = append(out, f)
		} else if remaining < 14*24*time.Hour {
			out = append(out, liveFinding(metas["LIVE-TLS-002"], addr, "expires "+leaf.NotAfter.Format(time.RFC3339)))
		}
	}
	return out
}

func metaByID(list []model.RuleMeta) map[string]model.RuleMeta {
	m := make(map[string]model.RuleMeta, len(list))
	for _, r := range list {
		m[r.ID] = r
	}
	return m
}

func liveFinding(meta model.RuleMeta, target, evidence string) model.Finding {
	return model.Finding{
		RuleID:      meta.ID,
		Category:    "live",
		Language:    model.LangInfra,
		Severity:    meta.Severity,
		Confidence:  model.ConfHigh,
		Title:       meta.Title,
		Message:     meta.Description,
		File:        target,
		Line:        1,
		Evidence:    evidence,
		Remediation: meta.Remediation,
		CWE:         meta.CWE,
	}
}
