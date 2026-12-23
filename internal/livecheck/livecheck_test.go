package livecheck

import (
	"context"
	"net/http"
	"net/http/httptest"
	"slices"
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

func TestEvaluateCAARecords(t *testing.T) {
	meta := model.RuleMeta{ID: "LIVE-DNS-003", Severity: model.SevHigh}
	if f := EvaluateCAARecords("example.com", []string{`issue "digicert.com"`}, meta); f == nil {
		t.Errorf("expected Blueprint #10 CAA warning for digicert-only")
	}
	if f := EvaluateCAARecords("example.com", []string{`issue "letsencrypt.org"`, `issue "ssl.com"`, `issue "digicert.com"`}, meta); f != nil {
		t.Errorf("did not expect warning when Universal SSL CAs are included")
	}
}
