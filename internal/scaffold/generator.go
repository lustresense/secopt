package scaffold

import (
	"bytes"
	"embed"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"text/template"

	"github.com/lustresense/secopt/internal/walker"
)

//go:embed templates/*.tmpl
var templateFS embed.FS

var (
	reValidDomain = regexp.MustCompile(`^[a-zA-Z0-9.-]+$`)
	reValidUser   = regexp.MustCompile(`^[a-z_][a-z0-9_-]*$`)
)

// Options controls hardened scaffold template rendering.
type Options struct {
	Type        string // caddy|nginx|systemd|cloudflared|pb-env|pb-migration|robots|backup|docker|all
	Domain      string
	Port        int
	ServiceUser string
	OutDir      string
	Force       bool
}

type templateData struct {
	Domain        string
	DomainEscaped string
	Port          int
	ServiceUser   string
}

type templateSpec struct {
	Type     string
	TmplFile string
	OutName  string
	Mode     os.FileMode
}

var specs = []templateSpec{
	{Type: "caddy", TmplFile: "templates/Caddyfile.tmpl", OutName: "Caddyfile", Mode: 0o644},
	{Type: "nginx", TmplFile: "templates/nginx.conf.tmpl", OutName: "nginx.conf", Mode: 0o644},
	{Type: "systemd", TmplFile: "templates/systemd.service.tmpl", OutName: "app.service", Mode: 0o644},
	{Type: "cloudflared", TmplFile: "templates/cloudflared.yml.tmpl", OutName: "cloudflared.yml", Mode: 0o644},
	{Type: "pb-env", TmplFile: "templates/pb_env.example.tmpl", OutName: "pb.env.example", Mode: 0o600},
	{Type: "pb-migration", TmplFile: "templates/pb_migration.js.tmpl", OutName: "1734760004_production_hardening.js", Mode: 0o644},
	{Type: "robots", TmplFile: "templates/robots.txt.tmpl", OutName: "robots.txt", Mode: 0o644},
	{Type: "backup", TmplFile: "templates/backup.sh.tmpl", OutName: "backup.sh", Mode: 0o750},
	{Type: "docker", TmplFile: "templates/Dockerfile.tmpl", OutName: "Dockerfile", Mode: 0o644},
}

// Validate checks domain, port, and service user inputs strictly.
func Validate(opts *Options) error {
	if opts.Domain == "" {
		opts.Domain = "example.com"
	}
	if !reValidDomain.MatchString(opts.Domain) || strings.Contains(opts.Domain, "..") {
		return fmt.Errorf("invalid domain %q", opts.Domain)
	}
	if opts.Port == 0 {
		opts.Port = 8090
	}
	if opts.Port < 1 || opts.Port > 65535 {
		return fmt.Errorf("invalid port %d (must be 1..65535)", opts.Port)
	}
	if opts.ServiceUser == "" {
		opts.ServiceUser = "appuser"
	}
	if !reValidUser.MatchString(opts.ServiceUser) {
		return fmt.Errorf("invalid service user %q", opts.ServiceUser)
	}
	if opts.Type == "" {
		opts.Type = "all"
	}
	opts.Type = strings.ToLower(strings.TrimSpace(opts.Type))
	if opts.Type != "all" {
		found := false
		for _, s := range specs {
			if s.Type == opts.Type {
				found = true
				break
			}
		}
		if !found {
			return fmt.Errorf("unknown scaffold type %q", opts.Type)
		}
	}
	return nil
}

// Render returns rendered filename -> contents without writing to disk (useful for testing).
func Render(opts Options) (map[string][]byte, error) {
	if err := Validate(&opts); err != nil {
		return nil, err
	}
	data := templateData{
		Domain:        opts.Domain,
		DomainEscaped: regexp.QuoteMeta(opts.Domain),
		Port:          opts.Port,
		ServiceUser:   opts.ServiceUser,
	}
	out := map[string][]byte{}
	for _, sp := range specs {
		if opts.Type != "all" && opts.Type != sp.Type {
			continue
		}
		raw, err := templateFS.ReadFile(sp.TmplFile)
		if err != nil {
			return nil, err
		}
		tpl, err := template.New(sp.OutName).Option("missingkey=error").Parse(string(raw))
		if err != nil {
			return nil, err
		}
		var buf bytes.Buffer
		if err := tpl.Execute(&buf, data); err != nil {
			return nil, err
		}
		out[sp.OutName] = buf.Bytes()
	}
	return out, nil
}

// Generate renders and writes templates atomically to opts.OutDir (refusing overwrite unless Force is true).
func Generate(opts Options) ([]string, error) {
	if opts.OutDir == "" {
		return nil, errors.New("output directory is required")
	}
	rendered, err := Render(opts)
	if err != nil {
		return nil, err
	}
	absOut, err := filepath.Abs(filepath.Clean(opts.OutDir))
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(absOut, 0o755); err != nil {
		return nil, err
	}
	var written []string
	for _, sp := range specs {
		content, ok := rendered[sp.OutName]
		if !ok {
			continue
		}
		target, err := walker.SafeJoin(absOut, sp.OutName)
		if err != nil {
			return nil, err
		}
		if !opts.Force {
			if _, err := os.Stat(target); err == nil {
				return nil, fmt.Errorf("refusing to overwrite existing file %s (pass --force)", target)
			}
		}
		if err := atomicWrite(target, content, sp.Mode); err != nil {
			return nil, err
		}
		written = append(written, target)
	}
	return written, nil
}

func atomicWrite(target string, data []byte, mode os.FileMode) error {
	tmp, err := os.CreateTemp(filepath.Dir(target), ".secopt-tmpl-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	if err := tmp.Chmod(mode); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	return os.Rename(tmpName, target)
}
