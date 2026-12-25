package livecheck

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/lustresense/secopt/internal/model"
)

func TestLiveCheckHardenedServer(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/health":
			w.WriteHeader(http.StatusOK)
		case "/":
			w.Header().Set("Strict-Transport-Security", "max-age=31536000")
			w.Header().Set("Content-Security-Policy", "default-src 'self'")
			w.Header().Set("X-Frame-Options", "DENY")
			w.Header().Set("X-Content-Type-Options", "nosniff")
			w.Header().Set("Referrer-Policy", "strict-origin-when-cross-origin")
			w.Header().Set("Permissions-Policy", "geolocation=()")
			w.Header().Set("Cross-Origin-Opener-Policy", "same-origin")
			w.Header().Set("Server", "cloudflare")
			if r.Header.Get("User-Agent") == "HTTrack/3.49" {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			w.WriteHeader(http.StatusOK)
		case "/_/", "/.env", "/.git/HEAD":
			w.WriteHeader(http.StatusNotFound)
		case "/og-banner.png":
			w.Header().Set("Cross-Origin-Resource-Policy", "cross-origin")
			w.WriteHeader(http.StatusOK)
		case "/media/photo.webp":
			w.WriteHeader(http.StatusForbidden)
		case "/admin":
			w.Header().Set("Location", "https://lustresense.cloudflareaccess.com/login")
			w.WriteHeader(http.StatusFound)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	findings, err := Run(context.Background(), Options{
		TargetURL:      srv.URL,
		MediaPath:      "/media/photo.webp",
		ExpectCFAccess: true,
		SkipDNS:        true,
		HTTPClient:     srv.Client(),
	})
	if err != nil {
		t.Fatalf("Run failed: %v", err)
	}
	if len(findings) != 0 {
		t.Fatalf("expected 0 findings on hardened mock server, got %+v", findings)
	}
}

func TestLiveCheckVulnerableServer(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/health":
			w.WriteHeader(http.StatusServiceUnavailable)
		case "/":
			w.Header().Set("Server", "nginx/1.24.0")
			w.WriteHeader(http.StatusOK)
		case "/_/":
			w.WriteHeader(http.StatusOK)
		case "/.env":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("DB_PASS=secret\n"))
		case "/og-banner.png":
			w.Header().Set("Cross-Origin-Resource-Policy", "same-origin")
			w.WriteHeader(http.StatusOK)
		case "/media/a.jpg":
			w.WriteHeader(http.StatusOK)
		case "/admin":
			w.WriteHeader(http.StatusOK)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	findings, err := Run(context.Background(), Options{
		TargetURL:  srv.URL,
		MediaPath:  "/media/a.jpg",
		SkipDNS:    true,
		StrictWAF:  true,
		HTTPClient: srv.Client(),
	})
	if err != nil {
		t.Fatalf("Run failed: %v", err)
	}
	ids := make([]string, 0, len(findings))
	for _, f := range findings {
		ids = append(ids, f.RuleID)
	}
	for _, want := range []string{
		"LIVE-HTTP-001", "LIVE-HTTP-002", "LIVE-HTTP-003", "LIVE-HTTP-004",
		"LIVE-HTTP-005", "LIVE-HTTP-006", "LIVE-HTTP-007", "LIVE-HTTP-008", "LIVE-HTTP-009",
	} {
		if !slices.Contains(ids, want) {
			t.Errorf("expected %s in %v", want, ids)
		}
	}
}

func TestSafeDialControl(t *testing.T) {
	blocked := []string{
		"127.0.0.1:80",
		"127.10.20.30:443",
		"[::1]:443",
		"[::ffff:127.0.0.1]:80",
		"10.0.0.1:80",
		"172.16.5.4:8080",
		"192.168.1.1:443",
		"[fc00::1]:80",
		"[fd12:3456::1]:443",
		"169.254.169.254:80",
		"[::ffff:169.254.169.254]:80",
		"[fe80::1]:80",
		"224.0.0.1:80",
		"[ff02::1]:80",
		"0.0.0.0:80",
		"[::]:80",
	}
	for _, addr := range blocked {
		err := safeDialControl("tcp", addr, nil)
		if err == nil {
			t.Errorf("expected safeDialControl to block %s, got nil", addr)
			continue
		}
		if !strings.Contains(err.Error(), "--allow-private") {
			t.Errorf("expected error for %s to mention --allow-private, got: %v", addr, err)
		}
	}

	allowed := []string{
		"93.184.216.34:443",
		"1.1.1.1:443",
		"[2606:2800:220:1:248:1893:25c8:1946]:443",
	}
	for _, addr := range allowed {
		if err := safeDialControl("tcp", addr, nil); err != nil {
			t.Errorf("expected safeDialControl to allow public addr %s, got: %v", addr, err)
		}
	}
}

func TestRunBlocksLoopbackWithoutAllowPrivate(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	_, err := Run(context.Background(), Options{
		TargetURL: srv.URL,
		SkipDNS:   true,
	})
	if err == nil {
		t.Fatal("expected SSRF protection error when probing loopback without AllowPrivate")
	}
	if !strings.Contains(err.Error(), "--allow-private") {
		t.Fatalf("expected error to mention --allow-private, got: %v", err)
	}
}

func TestRunSkipsSensitivePathsWithoutConfirmTarget(t *testing.T) {
	var hitSensitive bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/_/", "/.env", "/.git/HEAD":
			hitSensitive = true
			w.WriteHeader(http.StatusOK)
		default:
			w.WriteHeader(http.StatusOK)
		}
	}))
	defer srv.Close()

	findings, err := Run(context.Background(), Options{
		TargetURL:     srv.URL,
		AllowPrivate:  true,
		ConfirmTarget: false,
		SkipDNS:       true,
	})
	if err != nil {
		t.Fatalf("Run failed: %v", err)
	}
	if hitSensitive {
		t.Fatal("expected sensitive paths not to be probed when ConfirmTarget=false")
	}
	var infoSkipped int
	for _, f := range findings {
		if (f.RuleID == "LIVE-HTTP-004" || f.RuleID == "LIVE-HTTP-005") && f.Severity == model.SevInfo {
			infoSkipped++
		}
	}
	if infoSkipped != 2 {
		t.Fatalf("expected 2 INFO skipped findings for LIVE-HTTP-004/005, got %d: %+v", infoSkipped, findings)
	}
}

func TestEvaluateCAARecords(t *testing.T) {
	meta := model.RuleMeta{ID: "LIVE-DNS-003", Severity: model.SevHigh}
	if f := EvaluateCAARecords("example.com", []string{`issue "digicert.com"`}, meta); f == nil {
		t.Errorf("expected Blueprint #10 CAA warning for digicert-only")
	}
	if f := EvaluateCAARecords("example.com", []string{`issue "letsencrypt.org"`, `issue "ssl.com"`, `issue "digicert.com"`}, meta); f != nil {
		t.Errorf("did not expect warning when Universal SSL CAs are included")
	}
}

func TestParseResolvConfAndNormalizeAddr(t *testing.T) {
	sample := `
# generated by NetworkManager
; ignored comment
search example.local
nameserver 1.1.1.1
nameserver 8.8.8.8 # inline comment
nameserver 1.1.1.1
nameserver not-an-ip
nameserver 2606:4700:4700::1111
nameserver fe80::1%eth0
`
	got := parseResolvConf(sample)
	want := []string{"1.1.1.1:53", "8.8.8.8:53", "[2606:4700:4700::1111]:53", "[fe80::1%eth0]:53"}
	if !slices.Equal(got, want) {
		t.Fatalf("parseResolvConf = %v, want %v", got, want)
	}
	if empty := parseResolvConf("# only comments\n"); len(empty) != 0 {
		t.Errorf("expected empty slice for comments-only resolv.conf, got %v", empty)
	}
	if got := normalizeDNSAddr("9.9.9.9"); got != "9.9.9.9:53" {
		t.Errorf("normalizeDNSAddr(9.9.9.9) = %q", got)
	}
	if got := normalizeDNSAddr("9.9.9.9:5353"); got != "9.9.9.9:5353" {
		t.Errorf("normalizeDNSAddr(9.9.9.9:5353) = %q", got)
	}
	if got := normalizeDNSAddr("[2606:4700::1111]"); got != "[2606:4700::1111]:53" {
		t.Errorf("normalizeDNSAddr(ipv6) = %q", got)
	}
	if srvs := systemDNSServers(); len(srvs) == 0 {
		t.Errorf("expected systemDNSServers to return at least 1 server (or fallback)")
	}
}

func TestDNSQueryAndCAAResponseParsing(t *testing.T) {
	if buildDNSQuery("", 257) != nil {
		t.Errorf("expected nil query for empty domain")
	}
	if buildDNSQuery("a..b", 257) != nil {
		t.Errorf("expected nil query for empty label")
	}
	q := buildDNSQuery("example.com", 257)
	if len(q) == 0 {
		t.Fatal("expected non-empty DNS query packet")
	}
	// Construct a minimal DNS response echoing the query with 1 CAA answer: issue "digicert.com".
	resp := append([]byte{}, q...)
	resp[6] = 0
	resp[7] = 1 // ANCOUNT = 1
	rdata := append([]byte{0, 5}, []byte("issue")...)
	rdata = append(rdata, []byte("digicert.com")...)
	resp = append(resp, 0xC0, 0x0C) // compression pointer to QNAME
	resp = append(resp, 0x01, 0x01) // TYPE = 257 (CAA)
	resp = append(resp, 0x00, 0x01) // CLASS = IN
	resp = append(resp, 0, 0, 0, 60)
	resp = append(resp, 0, byte(len(rdata)))
	resp = append(resp, rdata...)

	caas := parseDNSCAAResponse(resp)
	if !slices.Equal(caas, []string{"issue digicert.com"}) {
		t.Fatalf("parseDNSCAAResponse = %v, want [issue digicert.com]", caas)
	}
	if parseDNSCAAResponse([]byte{1, 2, 3}) != nil {
		t.Errorf("expected nil for short DNS packet")
	}
}

func TestProbeDNSUnreachableReturnsInfoFinding(t *testing.T) {
	// Pass an invalid/unroutable port on loopback with immediate short timeout via cancelled context.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	metas := metaByID(LiveRuleMetas())
	findings := probeDNS(ctx, "example.invalid", "127.0.0.1:1", metas)
	var sawCAAInfo bool
	for _, f := range findings {
		if f.RuleID == "LIVE-DNS-003" && f.Severity == model.SevInfo && strings.Contains(f.Message, "unreachable") {
			sawCAAInfo = true
		}
	}
	if !sawCAAInfo {
		t.Fatalf("expected LIVE-DNS-003 INFO unreachable finding, got %+v", findings)
	}
}

func TestRunConfirmTargetProbesSensitivePaths(t *testing.T) {
	var hitEnv, hitGit, hitAdmin bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/health":
			w.WriteHeader(http.StatusOK)
		case "/":
			w.Header().Set("X-Powered-By", "Express")
			w.WriteHeader(http.StatusOK)
		case "/_/":
			hitAdmin = true
			w.WriteHeader(http.StatusOK)
		case "/.env":
			hitEnv = true
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("SECRET=1\n"))
		case "/.git/HEAD":
			hitGit = true
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("ref: refs/heads/main\n"))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	findings, err := Run(context.Background(), Options{
		TargetURL:     srv.URL,
		AllowPrivate:  true,
		ConfirmTarget: true,
		SkipDNS:       true,
	})
	if err != nil {
		t.Fatalf("Run failed: %v", err)
	}
	if !hitEnv || !hitGit || !hitAdmin {
		t.Fatalf("expected all sensitive paths probed when ConfirmTarget=true (env=%v git=%v admin=%v)", hitEnv, hitGit, hitAdmin)
	}
	var saw003, saw004, saw005 bool
	for _, f := range findings {
		switch f.RuleID {
		case "LIVE-HTTP-003":
			saw003 = true
		case "LIVE-HTTP-004":
			saw004 = f.Severity == model.SevCritical
		case "LIVE-HTTP-005":
			saw005 = f.Severity == model.SevCritical
		}
	}
	if !saw003 || !saw004 || !saw005 {
		t.Fatalf("expected LIVE-HTTP-003, critical 004, critical 005; got %+v", findings)
	}

	if _, err := Run(context.Background(), Options{TargetURL: "ftp://example.com"}); err == nil {
		t.Errorf("expected error for non-http(s) URL scheme")
	}
}

func TestSSRFExtendedPrefixesAndSPACatchAll(t *testing.T) {
	extraBlocked := []string{
		"100.64.0.1:8080",
		"100.127.255.254:443",
		"[::ffff:100.64.0.1]:80",
		"0.1.2.3:80",
		"192.0.0.1:80",
		"192.0.2.1:80",
		"198.18.0.1:80",
		"198.51.100.1:80",
		"203.0.113.1:80",
		"240.0.0.1:80",
		"255.255.255.255:80",
		"[2001:db8::1]:443",
	}
	for _, addr := range extraBlocked {
		if err := safeDialControl("tcp", addr, nil); err == nil {
			t.Errorf("expected safeDialControl to block %s, got nil", addr)
		}
	}

	// SPA catch-all returning HTTP 200 text/html for /.env and /.git/HEAD must NOT trigger LIVE-HTTP-005.
	spa := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/_/", "/.env", "/.git/HEAD":
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("<!doctype html><html><body>SPA</body></html>"))
		default:
			w.WriteHeader(http.StatusOK)
		}
	}))
	defer spa.Close()

	findings, err := Run(context.Background(), Options{
		TargetURL:     spa.URL,
		AllowPrivate:  true,
		ConfirmTarget: true,
		SkipDNS:       true,
	})
	if err != nil {
		t.Fatalf("SPA Run failed: %v", err)
	}
	for _, f := range findings {
		if f.RuleID == "LIVE-HTTP-005" {
			t.Errorf("SPA HTML 200 catch-all must not trigger LIVE-HTTP-005: %+v", f)
		}
	}

	// Detached commit SHA in /.git/HEAD (plain text) MUST trigger CRITICAL LIVE-HTTP-005.
	detached := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/.git/HEAD" {
			w.Header().Set("Content-Type", "text/plain")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("0123456789abcdef0123456789abcdef01234567\n"))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer detached.Close()

	findings, err = Run(context.Background(), Options{
		TargetURL:     detached.URL,
		AllowPrivate:  true,
		ConfirmTarget: true,
		SkipDNS:       true,
		SkipHealth:    true,
	})
	if err != nil {
		t.Fatalf("detached HEAD Run failed: %v", err)
	}
	var saw005 bool
	for _, f := range findings {
		if f.RuleID == "LIVE-HTTP-005" && f.Severity == model.SevCritical {
			saw005 = true
		}
	}
	if !saw005 {
		t.Errorf("expected CRITICAL LIVE-HTTP-005 for detached commit SHA, got %+v", findings)
	}

	// probeTLS against unreachable loopback refuses without AllowPrivate and emits LIVE-TLS-001.
	metas := metaByID(LiveRuleMetas())
	if tlsFindings := probeTLS("127.0.0.1:1", "localhost", false, metas); len(tlsFindings) != 1 || tlsFindings[0].RuleID != "LIVE-TLS-001" {
		t.Errorf("expected LIVE-TLS-001 on refused TLS dial, got %+v", tlsFindings)
	}
}

func TestLookupCAARecordsLocalUDPServer(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()

	go func() {
		buf := make([]byte, 512)
		n, addr, rerr := pc.ReadFrom(buf)
		if rerr != nil || n < 12 {
			return
		}
		resp := append([]byte{}, buf[:n]...)
		resp[2] = 0x81 // QR=1, RD=1
		resp[3] = 0x80 // RA=1
		resp[6] = 0
		resp[7] = 1 // ANCOUNT=1
		rdata := append([]byte{0, 5}, []byte("issue")...)
		rdata = append(rdata, []byte("digicert.com")...)
		resp = append(resp, 0xC0, 0x0C, 0x01, 0x01, 0x00, 0x01, 0, 0, 0, 60, 0, byte(len(rdata)))
		resp = append(resp, rdata...)
		_, _ = pc.WriteTo(resp, addr)
	}()

	caas, err := lookupCAARecords("example.com", pc.LocalAddr().String())
	if err != nil {
		t.Fatalf("lookupCAARecords failed: %v", err)
	}
	if !slices.Equal(caas, []string{"issue digicert.com"}) {
		t.Fatalf("unexpected CAA records: %v", caas)
	}
}

