package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"

	"github.com/lustresense/secopt/internal/autofix"
	"github.com/lustresense/secopt/internal/calibrate"
	"github.com/lustresense/secopt/internal/checksum"
	"github.com/lustresense/secopt/internal/config"
	"github.com/lustresense/secopt/internal/gate"
	"github.com/lustresense/secopt/internal/hook"
	"github.com/lustresense/secopt/internal/infra"
	"github.com/lustresense/secopt/internal/livecheck"
	"github.com/lustresense/secopt/internal/model"
	"github.com/lustresense/secopt/internal/report"
	"github.com/lustresense/secopt/internal/rules"
	"github.com/lustresense/secopt/internal/scaffold"
	"github.com/lustresense/secopt/internal/walker"
)

// reorderFlags moves flags before positional arguments so invocations like
// `secopt all . --no-color` or `secopt verify-hash file --checksums checksums.txt`
// work regardless of flag placement with stdlib flag.FlagSet.
func parseFlags(fs *flag.FlagSet, args []string) error {
	var flags, pos []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			pos = append(pos, args[i+1:]...)
			break
		}
		if len(a) > 1 && a[0] == '-' {
			flags = append(flags, a)
			name := strings.TrimLeft(a, "-")
			if strings.Contains(name, "=") {
				continue
			}
			f := fs.Lookup(name)
			if f == nil {
				continue
			}
			if bf, ok := f.Value.(interface{ IsBoolFlag() bool }); ok && bf.IsBoolFlag() {
				continue
			}
			if i+1 < len(args) {
				i++
				flags = append(flags, args[i])
			}
		} else {
			pos = append(pos, a)
		}
	}
	return fs.Parse(append(flags, pos...))
}

type globalFlags struct {
	format       string
	outPath      string
	failOn       string
	configPath   string
	includeTests bool
	noColor      bool
	verbose      bool
}

func addGlobalFlags(fs *flag.FlagSet) *globalFlags {
	g := &globalFlags{}
	fs.StringVar(&g.format, "format", "text", "Output format: text|json|sarif|md")
	fs.StringVar(&g.outPath, "out", "", "Write output atomically to file instead of stdout")
	fs.StringVar(&g.failOn, "fail-on", "", "Failure severity threshold: critical|high|medium|low|info|none")
	fs.StringVar(&g.configPath, "config", "", "Explicit .security-optimize.json path")
	fs.BoolVar(&g.includeTests, "include-tests", false, "Do not downgrade findings in test/fixture files")
	fs.BoolVar(&g.noColor, "no-color", false, "Disable ANSI colors")
	fs.BoolVar(&g.verbose, "verbose", false, "Verbose diagnostic messages to stderr")
	return g
}

func main() {
	if len(os.Args) < 2 {
		printUsage()
		os.Exit(model.ExitOperational)
	}
	sub := strings.ToLower(os.Args[1])
	args := os.Args[2:]

	var code int
	switch sub {
	case "calibrate":
		code = cmdCalibrate(args)
	case "scan":
		code = cmdScan(args)
	case "infra":
		code = cmdInfra(args)
	case "gate":
		code = cmdGate(args)
	case "live":
		code = cmdLive(args)
	case "fix":
		code = cmdFix(args)
	case "scaffold":
		code = cmdScaffold(args)
	case "verify-hash":
		code = cmdVerifyHash(args)
	case "hook":
		code = cmdHook(args)
	case "rules":
		code = cmdRules(args)
	case "all":
		code = cmdAll(args)
	case "version", "-v", "--version":
		code = cmdVersion()
	case "help", "-h", "--help":
		printUsage()
		code = model.ExitOK
	default:
		fmt.Fprintf(os.Stderr, "secopt: unknown subcommand %q\n", sub)
		printUsage()
		code = model.ExitOperational
	}
	os.Exit(code)
}

func printUsage() {
	fmt.Fprintf(os.Stderr, `%s v%s by %s (100%% Go stdlib, Zero LLM)

Usage:
  secopt <command> [flags] [target]

Commands:
  calibrate [path]      Detect languages, frameworks, scale, and anti-overengineering advice
  scan [path]           Run calibrated polyglot SAST, crypto, secrets, BaaS/DB, and cross-file scan
  infra [path]          Audit Caddyfile, Nginx, Docker/Compose, Systemd, Cloudflared, Backup, Blueprints
  gate [path]           Run anti-tamper git diff gate, risk tiering, and changed-file scan
  live <url>            Verify live HTTP headers, probes, TLS >= 1.2, and DNS (SPF/DMARC/CAA)
  fix [path]            Deterministic safe auto-fixer (--dry-run default, --apply to write)
  scaffold              Generate hardened embedded config templates
  verify-hash <file>    Verify SHA-256 checksum in constant time
  hook                  Universal AI CLI / Git lifecycle hook handler
  rules                 List and filter all built-in rules
  all [path]            Full pipeline: calibrate -> scan -> infra -> gate (+ optional --live <url>)
  version               Print tool version and platform metadata
`, model.BrandTitle, model.ToolVersion, model.Author)
}

func cmdVersion() int {
	fmt.Printf("%s %s (%s by %s, %s, %s/%s)\n",
		model.BinaryName, model.ToolVersion, model.BrandTitle, model.Author,
		runtime.Version(), runtime.GOOS, runtime.GOARCH)
	return model.ExitOK
}

func loadConfigAndTarget(g *globalFlags, targetArg string) (string, *config.Config, model.Severity, error) {
	if targetArg == "" {
		targetArg = "."
	}
	absTarget, err := filepath.Abs(filepath.Clean(targetArg))
	if err != nil {
		return "", nil, "", err
	}
	if _, err := os.Stat(absTarget); err != nil {
		return "", nil, "", err
	}
	cfgRoot := absTarget
	if fi, err := os.Stat(absTarget); err == nil && !fi.IsDir() {
		cfgRoot = filepath.Dir(absTarget)
	}
	cfg, err := config.Load(cfgRoot, g.configPath)
	if err != nil {
		return "", nil, "", err
	}
	if g.includeTests {
		cfg.IncludeTests = true
	}
	failOn := cfg.FailOnSeverity()
	if g.failOn != "" {
		parsed, ok := model.ParseSeverity(g.failOn)
		if !ok {
			return "", nil, "", fmt.Errorf("invalid --fail-on value %q", g.failOn)
		}
		failOn = parsed
	}
	return absTarget, cfg, failOn, nil
}

func emitReport(r model.Report, g *globalFlags) int {
	var data []byte
	var err error
	switch strings.ToLower(g.format) {
	case "text", "":
		data = []byte(report.RenderText(r, g.noColor))
	case "json":
		data, err = report.RenderJSON(r)
	case "sarif":
		data, err = report.RenderSARIF(r)
	case "md", "markdown":
		data = []byte(report.RenderMarkdown(r))
	default:
		fmt.Fprintf(os.Stderr, "secopt: unsupported format %q (want text|json|sarif|md)\n", g.format)
		return model.ExitOperational
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "secopt: render report: %v\n", err)
		return model.ExitOperational
	}
	if g.outPath != "" {
		if err := atomicWriteReport(g.outPath, data); err != nil {
			fmt.Fprintf(os.Stderr, "secopt: write %s: %v\n", g.outPath, err)
			return model.ExitOperational
		}
		return r.ExitCode
	}
	_, _ = os.Stdout.Write(data)
	return r.ExitCode
}

func atomicWriteReport(path string, data []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".secopt-out-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		_ = os.Remove(name)
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		_ = os.Remove(name)
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(name)
		return err
	}
	return os.Rename(name, path)
}

func splitCSV(s string) []string {
	if strings.TrimSpace(s) == "" {
		return nil
	}
	parts := strings.Split(s, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}

func toUpperSet(items []string) map[string]bool {
	if len(items) == 0 {
		return nil
	}
	m := make(map[string]bool, len(items))
	for _, it := range items {
		m[strings.ToUpper(strings.TrimSpace(it))] = true
	}
	return m
}

func cmdCalibrate(args []string) int {
	start := time.Now()
	fs := flag.NewFlagSet("calibrate", flag.ContinueOnError)
	g := addGlobalFlags(fs)
	writeCfg := fs.Bool("write-config", false, "Write starter .security-optimize.json in target root")
	if err := parseFlags(fs, args); err != nil {
		return model.ExitOperational
	}
	target, cfg, _, err := loadConfigAndTarget(g, fs.Arg(0))
	if err != nil {
		fmt.Fprintf(os.Stderr, "secopt calibrate: %v\n", err)
		return model.ExitOperational
	}
	entries, err := walker.Walk(target, walker.WalkOptions{MaxFileBytes: cfg.MaxFileBytes, IgnorePaths: cfg.IgnorePaths, ReadContent: false, IncludeBuild: true})
	if err != nil {
		fmt.Fprintf(os.Stderr, "secopt calibrate: %v\n", err)
		return model.ExitOperational
	}
	prof := calibrate.Calibrate(target, entries, cfg.ForceLanguages)
	if *writeCfg {
		cfgOut := filepath.Join(target, ".security-optimize.json")
		starter := config.Default()
		raw, _ := json.MarshalIndent(starter, "", "  ")
		if err := atomicWriteReport(cfgOut, append(raw, '\n')); err != nil {
			fmt.Fprintf(os.Stderr, "secopt calibrate: write config: %v\n", err)
			return model.ExitOperational
		}
	}
	r := model.Report{
		ToolVersion: model.ToolVersion, Author: model.Author, Command: "calibrate", Target: filepath.ToSlash(target),
		Timestamp: time.Now().UTC().Format(time.RFC3339), DurationMs: time.Since(start).Milliseconds(),
		Profile: prof, Summary: model.ReportSummary{}, Findings: []model.Finding{}, ExitCode: model.ExitOK,
	}
	return emitReport(r, g)
}

func cmdScan(args []string) int {
	start := time.Now()
	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	g := addGlobalFlags(fs)
	changedOnly := fs.Bool("changed-only", false, "Scan only files changed in git diff")
	langOverride := fs.String("lang", "", "Override detected languages (comma-separated)")
	only := fs.String("only", "", "Run only specified rule IDs (comma-separated)")
	if err := parseFlags(fs, args); err != nil {
		return model.ExitOperational
	}
	target, cfg, failOn, err := loadConfigAndTarget(g, fs.Arg(0))
	if err != nil {
		fmt.Fprintf(os.Stderr, "secopt scan: %v\n", err)
		return model.ExitOperational
	}
	if *langOverride != "" {
		cfg.ForceLanguages = append(cfg.ForceLanguages, splitCSV(*langOverride)...)
	}
	var onlyFiles map[string]bool
	if *changedOnly {
		res, err := gate.Run(context.Background(), gate.Options{Root: target})
		if err != nil {
			fmt.Fprintf(os.Stderr, "secopt scan --changed-only: %v\n", err)
			return model.ExitOperational
		}
		onlyFiles = map[string]bool{}
		for _, f := range res.ChangedFiles {
			onlyFiles[f] = true
		}
	}
	entries, err := walker.Walk(target, walker.WalkOptions{MaxFileBytes: cfg.MaxFileBytes, IgnorePaths: cfg.IgnorePaths, ReadContent: true, IncludeBuild: true, OnlyFiles: onlyFiles})
	if err != nil {
		fmt.Fprintf(os.Stderr, "secopt scan: %v\n", err)
		return model.ExitOperational
	}
	prof := calibrate.Calibrate(target, entries, cfg.ForceLanguages)
	sc := rules.NewScanContext(target, prof, cfg, entries, true)
	sc.OnlyRules = toUpperSet(splitCSV(*only))
	findings := rules.DefaultRegistry().Scan(sc, entries)
	exitCode := model.DetermineExitCode(findings, failOn, false)
	r := model.Report{
		ToolVersion: model.ToolVersion, Author: model.Author, Command: "scan", Target: filepath.ToSlash(target),
		Timestamp: time.Now().UTC().Format(time.RFC3339), DurationMs: time.Since(start).Milliseconds(),
		Profile: prof, Summary: model.Summarize(findings), Findings: findings, ExitCode: exitCode,
	}
	return emitReport(r, g)
}

func cmdInfra(args []string) int {
	start := time.Now()
	fs := flag.NewFlagSet("infra", flag.ContinueOnError)
	g := addGlobalFlags(fs)
	if err := parseFlags(fs, args); err != nil {
		return model.ExitOperational
	}
	target, cfg, failOn, err := loadConfigAndTarget(g, fs.Arg(0))
	if err != nil {
		fmt.Fprintf(os.Stderr, "secopt infra: %v\n", err)
		return model.ExitOperational
	}
	entries, err := walker.Walk(target, walker.WalkOptions{MaxFileBytes: cfg.MaxFileBytes, IgnorePaths: cfg.IgnorePaths, ReadContent: true})
	if err != nil {
		fmt.Fprintf(os.Stderr, "secopt infra: %v\n", err)
		return model.ExitOperational
	}
	findings := applyConfigToFindings(cfg, infra.AuditFiles(entries))
	exitCode := model.DetermineExitCode(findings, failOn, false)
	r := model.Report{
		ToolVersion: model.ToolVersion, Author: model.Author, Command: "infra", Target: filepath.ToSlash(target),
		Timestamp: time.Now().UTC().Format(time.RFC3339), DurationMs: time.Since(start).Milliseconds(),
		Summary: model.Summarize(findings), Findings: findings, ExitCode: exitCode,
	}
	return emitReport(r, g)
}

func cmdGate(args []string) int {
	start := time.Now()
	fs := flag.NewFlagSet("gate", flag.ContinueOnError)
	g := addGlobalFlags(fs)
	baseRef := fs.String("base", "", "Base git ref for diff (<ref>...HEAD)")
	staged := fs.Bool("staged", false, "Inspect staged changes (--cached)")
	provOut := fs.String("provenance-out", "", "Write machine-readable provenance JSON to path")
	if err := parseFlags(fs, args); err != nil {
		return model.ExitOperational
	}
	target, cfg, failOn, err := loadConfigAndTarget(g, fs.Arg(0))
	if err != nil {
		fmt.Fprintf(os.Stderr, "secopt gate: %v\n", err)
		return model.ExitOperational
	}
	res, err := gate.Run(context.Background(), gate.Options{Root: target, BaseRef: *baseRef, Staged: *staged})
	if err != nil {
		fmt.Fprintf(os.Stderr, "secopt gate: %v\n", err)
		return model.ExitOperational
	}

	findings := append([]model.Finding{}, res.Findings...)
	if len(res.ChangedFiles) > 0 {
		only := map[string]bool{}
		for _, f := range res.ChangedFiles {
			only[f] = true
		}
		entries, err := walker.Walk(target, walker.WalkOptions{MaxFileBytes: cfg.MaxFileBytes, IgnorePaths: cfg.IgnorePaths, ReadContent: true, OnlyFiles: only})
		if err == nil && len(entries) > 0 {
			prof := calibrate.Calibrate(target, entries, cfg.ForceLanguages)
			sc := rules.NewScanContext(target, prof, cfg, entries, false)
			findings = append(findings, rules.DefaultRegistry().Scan(sc, entries)...)
			findings = append(findings, applyConfigToFindings(cfg, infra.AuditFiles(entries))...)
		}
	}
	findings = model.DeduplicateAndSort(findings)
	exitCode := model.DetermineExitCode(findings, failOn, res.Tampered)
	sum := model.Summarize(findings)

	if *provOut != "" {
		verdict := "PASS"
		if exitCode == model.ExitTamper {
			verdict = "TAMPERED"
		} else if exitCode != model.ExitOK {
			verdict = "FAIL"
		}
		prov := gate.Provenance{
			Schema: "lustresense.secopt.provenance.v1", ToolVersion: model.ToolVersion,
			HeadSHA: res.HeadSHA, BaseRef: *baseRef, RiskTier: res.RiskTier,
			ChangedFiles: res.ChangedFiles, Tampered: res.Tampered, Verdict: verdict,
			ExitCode: exitCode, TimestampUTC: time.Now().UTC().Format(time.RFC3339), Summary: sum,
		}
		if err := gate.WriteProvenance(*provOut, prov); err != nil {
			fmt.Fprintf(os.Stderr, "secopt gate: write provenance: %v\n", err)
			return model.ExitOperational
		}
	}

	r := model.Report{
		ToolVersion: model.ToolVersion, Author: model.Author, Command: "gate", Target: filepath.ToSlash(target),
		Timestamp: time.Now().UTC().Format(time.RFC3339), DurationMs: time.Since(start).Milliseconds(),
		RiskTier: res.RiskTier, Tampered: res.Tampered, Summary: sum, Findings: findings, ExitCode: exitCode,
	}
	return emitReport(r, g)
}

func cmdLive(args []string) int {
	start := time.Now()
	fs := flag.NewFlagSet("live", flag.ContinueOnError)
	g := addGlobalFlags(fs)
	healthPath := fs.String("health-path", "/api/health", "Health check endpoint path")
	ogPath := fs.String("og-path", "/og-banner.png", "OG social preview image path")
	mediaPath := fs.String("media-path", "", "Protected media path for hotlink check")
	adminPath := fs.String("admin-path", "/admin", "Admin endpoint path")
	expectCF := fs.Bool("expect-cf-access", false, "Require 302 redirect to cloudflareaccess.com on admin path")
	skipDNS := fs.Bool("skip-dns", false, "Skip SPF/DMARC/CAA DNS probes")
	skipHealth := fs.Bool("skip-health", false, "Skip HTTP health endpoint probe")
	strictWAF := fs.Bool("strict-waf", false, "Treat unblocked HTTrack UA as low finding instead of info")
	dnsServer := fs.String("dns-server", "", "Custom DNS server for CAA/TXT lookup")
	if err := parseFlags(fs, args); err != nil {
		return model.ExitOperational
	}
	rawURL := fs.Arg(0)
	if rawURL == "" {
		fmt.Fprintln(os.Stderr, "secopt live: target URL is required")
		return model.ExitOperational
	}
	failOn := model.SevHigh
	if g.failOn != "" {
		p, ok := model.ParseSeverity(g.failOn)
		if !ok {
			fmt.Fprintf(os.Stderr, "secopt live: invalid --fail-on %q\n", g.failOn)
			return model.ExitOperational
		}
		failOn = p
	}
	findings, err := livecheck.Run(context.Background(), livecheck.Options{
		TargetURL: rawURL, HealthPath: *healthPath, OGPath: *ogPath, MediaPath: *mediaPath,
		AdminPath: *adminPath, ExpectCFAccess: *expectCF, SkipDNS: *skipDNS, SkipHealth: *skipHealth,
		StrictWAF: *strictWAF, DNSServer: *dnsServer,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "secopt live: %v\n", err)
		return model.ExitOperational
	}
	exitCode := model.DetermineExitCode(findings, failOn, false)
	r := model.Report{
		ToolVersion: model.ToolVersion, Author: model.Author, Command: "live", Target: rawURL,
		Timestamp: time.Now().UTC().Format(time.RFC3339), DurationMs: time.Since(start).Milliseconds(),
		Summary: model.Summarize(findings), Findings: findings, ExitCode: exitCode,
	}
	return emitReport(r, g)
}

func cmdFix(args []string) int {
	fs := flag.NewFlagSet("fix", flag.ContinueOnError)
	g := addGlobalFlags(fs)
	dryRun := fs.Bool("dry-run", true, "Preview unified diffs without modifying files")
	apply := fs.Bool("apply", false, "Apply deterministic safe fixes atomically")
	only := fs.String("only", "", "Limit fixes by fix ID or rule ID (comma-separated)")
	if err := parseFlags(fs, args); err != nil {
		return model.ExitOperational
	}
	target, cfg, _, err := loadConfigAndTarget(g, fs.Arg(0))
	if err != nil {
		fmt.Fprintf(os.Stderr, "secopt fix: %v\n", err)
		return model.ExitOperational
	}
	shouldApply := *apply
	if !*dryRun && !*apply {
		shouldApply = false
	}
	entries, err := walker.Walk(target, walker.WalkOptions{MaxFileBytes: cfg.MaxFileBytes, IgnorePaths: cfg.IgnorePaths, ReadContent: true, IncludeBuild: true})
	if err != nil {
		fmt.Fprintf(os.Stderr, "secopt fix: %v\n", err)
		return model.ExitOperational
	}
	changes, err := autofix.Run(autofix.Options{Root: target, Apply: shouldApply, Only: toUpperSet(splitCSV(*only))}, entries)
	if err != nil {
		fmt.Fprintf(os.Stderr, "secopt fix: %v\n", err)
		return model.ExitOperational
	}
	if strings.ToLower(g.format) == "json" {
		data, _ := json.MarshalIndent(changes, "", "  ")
		data = append(data, '\n')
		if g.outPath != "" {
			if err := atomicWriteReport(g.outPath, data); err != nil {
				fmt.Fprintf(os.Stderr, "secopt fix: %v\n", err)
				return model.ExitOperational
			}
			return model.ExitOK
		}
		_, _ = os.Stdout.Write(data)
		return model.ExitOK
	}
	if len(changes) == 0 {
		fmt.Println("No deterministic auto-fixes applicable.")
		return model.ExitOK
	}
	mode := "DRY-RUN"
	if shouldApply {
		mode = "APPLIED"
	}
	for _, c := range changes {
		fmt.Printf("[%s] %s (%s) %s -> %s\n", mode, c.FixID, c.RuleID, c.Action, c.File)
		if c.Note != "" {
			fmt.Printf("  note: %s\n", c.Note)
		}
		if c.Diff != "" {
			fmt.Print(c.Diff)
		}
	}
	return model.ExitOK
}

func cmdScaffold(args []string) int {
	fs := flag.NewFlagSet("scaffold", flag.ContinueOnError)
	typ := fs.String("type", "all", "Template type: caddy|nginx|systemd|cloudflared|pb-env|pb-migration|robots|backup|docker|all")
	domain := fs.String("domain", "example.com", "Target domain name")
	port := fs.Int("port", 8090, "Local origin backend port")
	user := fs.String("user", "appuser", "Non-root systemd service user")
	outDir := fs.String("out", "./secopt-scaffold", "Output directory")
	force := fs.Bool("force", false, "Allow overwriting existing files")
	if err := parseFlags(fs, args); err != nil {
		return model.ExitOperational
	}
	written, err := scaffold.Generate(scaffold.Options{
		Type: *typ, Domain: *domain, Port: *port, ServiceUser: *user, OutDir: *outDir, Force: *force,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "secopt scaffold: %v\n", err)
		return model.ExitOperational
	}
	for _, p := range written {
		fmt.Printf("Generated: %s\n", filepath.ToSlash(p))
	}
	return model.ExitOK
}

func cmdVerifyHash(args []string) int {
	fs := flag.NewFlagSet("verify-hash", flag.ContinueOnError)
	expected := fs.String("sha256", "", "Expected 64-char hex SHA-256 digest")
	checksumsPath := fs.String("checksums", "", "Path to checksums.txt file")
	if err := parseFlags(fs, args); err != nil {
		return model.ExitOperational
	}
	target := fs.Arg(0)
	if target == "" {
		fmt.Fprintln(os.Stderr, "secopt verify-hash: target file is required")
		return model.ExitOperational
	}
	var err error
	if *checksumsPath != "" {
		err = checksum.VerifyAgainstChecksumsFile(target, *checksumsPath)
	} else if *expected != "" {
		err = checksum.VerifyFileSHA256(target, *expected)
	} else {
		sum, hashErr := checksum.FileSHA256(target)
		if hashErr != nil {
			fmt.Fprintf(os.Stderr, "secopt verify-hash: %v\n", hashErr)
			return model.ExitOperational
		}
		fmt.Printf("%s  %s\n", sum, filepath.Base(target))
		return model.ExitOK
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "secopt verify-hash: FAIL: %v\n", err)
		return model.ExitFindings
	}
	fmt.Printf("OK: %s SHA-256 verified (constant-time)\n", filepath.Base(target))
	return model.ExitOK
}

func cmdHook(args []string) int {
	fs := flag.NewFlagSet("hook", flag.ContinueOnError)
	event := fs.String("event", "pre", "Hook event: pre|post|stop")
	host := fs.String("host", "auto", "Host format: auto|agy|claude|gemini|codex|portable|git")
	blockOn := fs.String("block-on", "critical", "Blocking severity threshold: critical|high")
	if err := parseFlags(fs, args); err != nil {
		return model.ExitOperational
	}
	sev, ok := model.ParseSeverity(*blockOn)
	if !ok || sev == "" {
		sev = model.SevCritical
	}
	if err := hook.Handle(context.Background(), os.Stdin, os.Stdout, hook.Options{Event: *event, Host: *host, BlockOn: sev}); err != nil {
		_, _ = os.Stdout.Write([]byte("{}\n"))
		return model.ExitOK
	}
	return model.ExitOK
}

func allCatalogRules() []model.RuleMeta {
	var all []model.RuleMeta
	all = append(all, rules.AllRuleMetas()...)
	all = append(all, infra.AllInfraRuleMetas()...)
	all = append(all, gate.GateRuleMetas()...)
	all = append(all, livecheck.LiveRuleMetas()...)
	sort.Slice(all, func(i, j int) bool { return all[i].ID < all[j].ID })
	return all
}

func cmdRules(args []string) int {
	fs := flag.NewFlagSet("rules", flag.ContinueOnError)
	langFilter := fs.String("lang", "", "Filter by language")
	catFilter := fs.String("category", "", "Filter by category")
	search := fs.String("search", "", "Substring search in ID, title, or alias")
	format := fs.String("format", "text", "Output format: text|json|md")
	if err := parseFlags(fs, args); err != nil {
		return model.ExitOperational
	}
	lf := strings.ToLower(strings.TrimSpace(*langFilter))
	cf := strings.ToLower(strings.TrimSpace(*catFilter))
	sf := strings.ToLower(strings.TrimSpace(*search))

	var filtered []model.RuleMeta
	for _, m := range allCatalogRules() {
		if cf != "" && strings.ToLower(m.Category) != cf {
			continue
		}
		if lf != "" {
			match := false
			for _, l := range m.Languages {
				if string(l) == lf || l == model.LangUniversal {
					match = true
					break
				}
			}
			if !match {
				continue
			}
		}
		if sf != "" {
			hay := strings.ToLower(m.ID + " " + m.LegacyAlias + " " + m.Title + " " + m.Description)
			if !strings.Contains(hay, sf) {
				continue
			}
		}
		filtered = append(filtered, m)
	}

	switch strings.ToLower(*format) {
	case "json":
		data, _ := json.MarshalIndent(filtered, "", "  ")
		_, _ = os.Stdout.Write(append(data, '\n'))
	case "md", "markdown":
		fmt.Println("| Rule ID | Legacy Alias | Category | Severity | Languages | Title |")
		fmt.Println("|---|---|---|---|---|---|")
		for _, m := range filtered {
			ls := make([]string, 0, len(m.Languages))
			for _, l := range m.Languages {
				ls = append(ls, string(l))
			}
			fmt.Printf("| `%s` | `%s` | %s | %s | %s | %s |\n",
				m.ID, m.LegacyAlias, m.Category, m.Severity, strings.Join(ls, ", "), m.Title)
		}
	default:
		for _, m := range filtered {
			alias := ""
			if m.LegacyAlias != "" {
				alias = " (" + m.LegacyAlias + ")"
			}
			fmt.Printf("%-14s [%-8s] %-9s %s%s\n", m.ID, m.Severity, m.Category, m.Title, alias)
		}
		fmt.Printf("\nTotal rules listed: %d\n", len(filtered))
	}
	return model.ExitOK
}

func cmdAll(args []string) int {
	start := time.Now()
	fs := flag.NewFlagSet("all", flag.ContinueOnError)
	g := addGlobalFlags(fs)
	liveURL := fs.String("live", "", "Optional live HTTPS URL to probe as part of full pipeline")
	if err := parseFlags(fs, args); err != nil {
		return model.ExitOperational
	}
	target, cfg, failOn, err := loadConfigAndTarget(g, fs.Arg(0))
	if err != nil {
		fmt.Fprintf(os.Stderr, "secopt all: %v\n", err)
		return model.ExitOperational
	}

	entries, err := walker.Walk(target, walker.WalkOptions{MaxFileBytes: cfg.MaxFileBytes, IgnorePaths: cfg.IgnorePaths, ReadContent: true, IncludeBuild: true})
	if err != nil {
		fmt.Fprintf(os.Stderr, "secopt all: %v\n", err)
		return model.ExitOperational
	}

	prof := calibrate.Calibrate(target, entries, cfg.ForceLanguages)
	sc := rules.NewScanContext(target, prof, cfg, entries, true)
	findings := rules.DefaultRegistry().Scan(sc, entries)
	findings = append(findings, applyConfigToFindings(cfg, infra.AuditFiles(entries))...)

	var riskTier model.RiskTier
	tampered := false
	if gate.IsGitRepo(context.Background(), target) {
		if res, err := gate.Run(context.Background(), gate.Options{Root: target}); err == nil {
			riskTier = res.RiskTier
			tampered = res.Tampered
			findings = append(findings, res.Findings...)
		} else if g.verbose {
			fmt.Fprintf(os.Stderr, "secopt all: git gate skipped: %v\n", err)
		}
	}

	if *liveURL != "" {
		lf, err := livecheck.Run(context.Background(), livecheck.Options{TargetURL: *liveURL})
		if err != nil {
			fmt.Fprintf(os.Stderr, "secopt all --live: %v\n", err)
			return model.ExitOperational
		}
		findings = append(findings, lf...)
	}

	findings = model.DeduplicateAndSort(findings)
	exitCode := model.DetermineExitCode(findings, failOn, tampered)
	r := model.Report{
		ToolVersion: model.ToolVersion, Author: model.Author, Command: "all", Target: filepath.ToSlash(target),
		Timestamp: time.Now().UTC().Format(time.RFC3339), DurationMs: time.Since(start).Milliseconds(),
		Profile: prof, RiskTier: riskTier, Tampered: tampered,
		Summary: model.Summarize(findings), Findings: findings, ExitCode: exitCode,
	}
	return emitReport(r, g)
}

func applyConfigToFindings(cfg *config.Config, in []model.Finding) []model.Finding {
	out := make([]model.Finding, 0, len(in))
	for _, f := range in {
		if cfg.IsDisabled(f.RuleID) {
			continue
		}
		f.Severity = cfg.EffectiveSeverity(f.RuleID, f.Severity)
		out = append(out, f)
	}
	return out
}
