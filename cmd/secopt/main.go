package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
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
	includeTests  bool
	noColor       bool
	verbose       bool
	groupByRule   bool
	baseline      string
	writeBaseline string
}

func addGlobalFlags(fs *flag.FlagSet) *globalFlags {
	g := &globalFlags{}
	fs.StringVar(&g.format, "format", "text", "Output format: text|json|sarif|md")
	fs.StringVar(&g.outPath, "out", "", "Write output atomically to file instead of stdout")
	fs.StringVar(&g.failOn, "fail-on", "", "Failure severity threshold: critical|high|medium|low|info|none")
	fs.StringVar(&g.configPath, "config", "", "Explicit .secopt.json path (also accepts legacy .security-optimize.json)")
	fs.BoolVar(&g.includeTests, "include-tests", false, "Do not downgrade findings in test/fixture files")
	fs.BoolVar(&g.noColor, "no-color", false, "Disable ANSI colors")
	fs.BoolVar(&g.verbose, "verbose", false, "Verbose diagnostic messages to stderr")
	fs.BoolVar(&g.groupByRule, "group-by-rule", false, "Group text findings by RuleID")
	fs.StringVar(&g.baseline, "baseline", "", "Path to .secopt-baseline.json to suppress known findings")
	fs.StringVar(&g.writeBaseline, "write-baseline", "", "Write current finding fingerprints to baseline JSON file")
	return g
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) < 1 {
		printUsage(stderr)
		return model.ExitOperational
	}
	sub := strings.ToLower(args[0])
	rest := args[1:]

	switch sub {
	case "init":
		return cmdInit(rest, stdout, stderr)
	case "calibrate":
		return cmdCalibrate(rest, stdout, stderr)
	case "scan":
		return cmdScan(rest, stdout, stderr)
	case "infra":
		return cmdInfra(rest, stdout, stderr)
	case "gate":
		return cmdGate(rest, stdout, stderr)
	case "live":
		return cmdLive(rest, stdout, stderr)
	case "fix":
		return cmdFix(rest, stdout, stderr)
	case "scaffold":
		return cmdScaffold(rest, stdout, stderr)
	case "verify-hash":
		return cmdVerifyHash(rest, stdout, stderr)
	case "hook":
		return cmdHook(rest, stdout, stderr)
	case "rules":
		return cmdRules(rest, stdout, stderr)
	case "all":
		return cmdAll(rest, stdout, stderr)
	case "version", "-v", "--version":
		return cmdVersion(stdout)
	case "help", "-h", "--help":
		printUsage(stderr)
		return model.ExitOK
	default:
		fmt.Fprintf(stderr, "secopt: unknown subcommand %q\n", sub)
		printUsage(stderr)
		return model.ExitOperational
	}
}

func printUsage(stderr io.Writer) {
	fmt.Fprintf(stderr, `%s v%s by %s (100%% Go stdlib, Zero LLM)

Usage:
  secopt <command> [flags] [target]

Core Commands:
  all [path]            Full pipeline: calibrate -> scan -> infra -> gate (+ optional --live <url>)
  scan [path]           Run calibrated polyglot SAST, crypto, secrets, BaaS/DB, and cross-file scan
  hook                  Universal AI CLI / Git lifecycle hook handler
  gate [path]           Run anti-tamper git diff gate, risk tiering, and changed-file scan
  infra [path]          Audit Caddyfile, Nginx, Docker/Compose, Systemd, Cloudflared, Backup, Blueprints
  rules                 List and filter all built-in rules
  version               Print tool version and platform metadata

Utility Commands:
  init [path]           Write canonical starter .secopt.json config in target directory
  calibrate [path]      Detect languages, frameworks, scale, and anti-overengineering advice
  fix [path]            5 deterministic safe fixers (--dry-run default, backup-first on --apply)
  scaffold              Generate hardened embedded config templates
  live <url>            Verify live HTTP headers, TLS >= 1.2, and DNS (SSRF-guarded by default)
  verify-hash <file>    Verify SHA-256 checksum in constant time
`, model.BrandTitle, model.ToolVersion, model.Author)
}

func cmdVersion(stdout io.Writer) int {
	fmt.Fprintf(stdout, "%s %s (%s by %s, %s, %s/%s)\n",
		model.BinaryName, model.ToolVersion, model.BrandTitle, model.Author,
		runtime.Version(), runtime.GOOS, runtime.GOARCH)
	return model.ExitOK
}

func cmdInit(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("init", flag.ContinueOnError)
	fs.SetOutput(stderr)
	force := fs.Bool("force", false, "Overwrite existing .secopt.json if present")
	if err := parseFlags(fs, args); err != nil {
		return model.ExitOperational
	}
	targetArg := fs.Arg(0)
	if targetArg == "" {
		targetArg = "."
	}
	absTarget, err := filepath.Abs(filepath.Clean(targetArg))
	if err != nil {
		fmt.Fprintf(stderr, "secopt init: %v\n", err)
		return model.ExitOperational
	}
	if err := os.MkdirAll(absTarget, 0o755); err != nil {
		fmt.Fprintf(stderr, "secopt init: %v\n", err)
		return model.ExitOperational
	}
	cfgOut := filepath.Join(absTarget, ".secopt.json")
	if !*force {
		if _, err := os.Lstat(cfgOut); err == nil {
			fmt.Fprintf(stderr, "secopt init: %s already exists (pass --force to overwrite)\n", cfgOut)
			return model.ExitOperational
		}
	}
	raw, err := json.MarshalIndent(config.Default(), "", "  ")
	if err != nil {
		fmt.Fprintf(stderr, "secopt init: %v\n", err)
		return model.ExitOperational
	}
	if err := atomicWriteReport(cfgOut, append(raw, '\n')); err != nil {
		fmt.Fprintf(stderr, "secopt init: write config: %v\n", err)
		return model.ExitOperational
	}
	fmt.Fprintf(stdout, "Initialized: %s\n", filepath.ToSlash(cfgOut))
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

func emitReport(r model.Report, g *globalFlags, stdout, stderr io.Writer) int {
	if g.writeBaseline != "" {
		if err := model.SaveBaseline(g.writeBaseline, r.Findings); err != nil {
			fmt.Fprintf(stderr, "secopt: write-baseline error: %v\n", err)
			return model.ExitOperational
		}
		if g.verbose {
			fmt.Fprintf(stderr, "secopt: wrote baseline (%d findings) to %s\n", len(r.Findings), g.writeBaseline)
		}
	}
	if g.baseline != "" {
		bl, err := model.LoadBaseline(g.baseline)
		if err != nil {
			fmt.Fprintf(stderr, "secopt: baseline error: %v\n", err)
			return model.ExitOperational
		}
		kept, suppressed := model.FilterBaseline(r.Findings, bl)
		r.Findings = kept
		r.Summary = model.Summarize(kept)
		failOn := model.SevHigh
		if g.failOn != "" {
			if p, ok := model.ParseSeverity(g.failOn); ok {
				failOn = p
			}
		}
		r.ExitCode = model.DetermineExitCode(kept, failOn, r.Tampered)
		if suppressed > 0 && g.verbose {
			fmt.Fprintf(stderr, "secopt: baseline suppressed %d known finding(s)\n", suppressed)
		}
	}
	var data []byte
	var err error
	switch strings.ToLower(g.format) {
	case "text", "":
		if g.groupByRule {
			data = []byte(report.RenderTextGrouped(r, g.noColor))
		} else {
			data = []byte(report.RenderText(r, g.noColor))
		}
	case "json":
		data, err = report.RenderJSON(r)
	case "sarif":
		data, err = report.RenderSARIF(r)
	case "md", "markdown":
		data = []byte(report.RenderMarkdown(r))
	default:
		fmt.Fprintf(stderr, "secopt: unsupported format %q (want text|json|sarif|md)\n", g.format)
		return model.ExitOperational
	}
	if err != nil {
		fmt.Fprintf(stderr, "secopt: render report: %v\n", err)
		return model.ExitOperational
	}
	if g.outPath != "" {
		if err := atomicWriteReport(g.outPath, data); err != nil {
			fmt.Fprintf(stderr, "secopt: write %s: %v\n", g.outPath, err)
			return model.ExitOperational
		}
		return r.ExitCode
	}
	_, _ = stdout.Write(data)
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

func cmdCalibrate(args []string, stdout, stderr io.Writer) int {
	start := time.Now()
	fs := flag.NewFlagSet("calibrate", flag.ContinueOnError)
	fs.SetOutput(stderr)
	g := addGlobalFlags(fs)
	writeCfg := fs.Bool("write-config", false, "Write starter .secopt.json in target root")
	if err := parseFlags(fs, args); err != nil {
		return model.ExitOperational
	}
	target, cfg, _, err := loadConfigAndTarget(g, fs.Arg(0))
	if err != nil {
		fmt.Fprintf(stderr, "secopt calibrate: %v\n", err)
		return model.ExitOperational
	}
	entries, err := walker.Walk(target, walker.WalkOptions{MaxFileBytes: cfg.MaxFileBytes, IgnorePaths: cfg.IgnorePaths, ReadContent: false, IncludeBuild: true})
	if err != nil {
		fmt.Fprintf(stderr, "secopt calibrate: %v\n", err)
		return model.ExitOperational
	}
	prof := calibrate.Calibrate(target, entries, cfg.ForceLanguages)
	if *writeCfg {
		cfgOut := filepath.Join(target, ".secopt.json")
		starter := config.Default()
		raw, _ := json.MarshalIndent(starter, "", "  ")
		if err := atomicWriteReport(cfgOut, append(raw, '\n')); err != nil {
			fmt.Fprintf(stderr, "secopt calibrate: write config: %v\n", err)
			return model.ExitOperational
		}
	}
	r := model.Report{
		ToolVersion: model.ToolVersion, Author: model.Author, Command: "calibrate", Target: filepath.ToSlash(target),
		Timestamp: time.Now().UTC().Format(time.RFC3339), DurationMs: time.Since(start).Milliseconds(),
		Profile: prof, Summary: model.ReportSummary{}, Findings: []model.Finding{}, ExitCode: model.ExitOK,
	}
	return emitReport(r, g, stdout, stderr)
}

func cmdScan(args []string, stdout, stderr io.Writer) int {
	start := time.Now()
	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	fs.SetOutput(stderr)
	g := addGlobalFlags(fs)
	changedOnly := fs.Bool("changed-only", false, "Scan only files changed in git diff")
	langOverride := fs.String("lang", "", "Override detected languages (comma-separated)")
	only := fs.String("only", "", "Run only specified rule IDs (comma-separated)")
	if err := parseFlags(fs, args); err != nil {
		return model.ExitOperational
	}
	target, cfg, failOn, err := loadConfigAndTarget(g, fs.Arg(0))
	if err != nil {
		fmt.Fprintf(stderr, "secopt scan: %v\n", err)
		return model.ExitOperational
	}
	if *langOverride != "" {
		cfg.ForceLanguages = append(cfg.ForceLanguages, splitCSV(*langOverride)...)
	}
	var onlyFiles map[string]bool
	if *changedOnly {
		res, err := gate.Run(context.Background(), gate.Options{Root: target})
		if err != nil {
			fmt.Fprintf(stderr, "secopt scan --changed-only: %v\n", err)
			return model.ExitOperational
		}
		onlyFiles = map[string]bool{}
		for _, f := range res.ChangedFiles {
			onlyFiles[f] = true
		}
	}
	entries, err := walker.Walk(target, walker.WalkOptions{MaxFileBytes: cfg.MaxFileBytes, IgnorePaths: cfg.IgnorePaths, ReadContent: true, IncludeBuild: true, OnlyFiles: onlyFiles})
	if err != nil {
		fmt.Fprintf(stderr, "secopt scan: %v\n", err)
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
	return emitReport(r, g, stdout, stderr)
}

func cmdInfra(args []string, stdout, stderr io.Writer) int {
	start := time.Now()
	fs := flag.NewFlagSet("infra", flag.ContinueOnError)
	fs.SetOutput(stderr)
	g := addGlobalFlags(fs)
	if err := parseFlags(fs, args); err != nil {
		return model.ExitOperational
	}
	target, cfg, failOn, err := loadConfigAndTarget(g, fs.Arg(0))
	if err != nil {
		fmt.Fprintf(stderr, "secopt infra: %v\n", err)
		return model.ExitOperational
	}
	entries, err := walker.Walk(target, walker.WalkOptions{MaxFileBytes: cfg.MaxFileBytes, IgnorePaths: cfg.IgnorePaths, ReadContent: true})
	if err != nil {
		fmt.Fprintf(stderr, "secopt infra: %v\n", err)
		return model.ExitOperational
	}
	findings := applyConfigToFindings(cfg, infra.AuditFiles(entries))
	exitCode := model.DetermineExitCode(findings, failOn, false)
	r := model.Report{
		ToolVersion: model.ToolVersion, Author: model.Author, Command: "infra", Target: filepath.ToSlash(target),
		Timestamp: time.Now().UTC().Format(time.RFC3339), DurationMs: time.Since(start).Milliseconds(),
		Summary: model.Summarize(findings), Findings: findings, ExitCode: exitCode,
	}
	return emitReport(r, g, stdout, stderr)
}

func cmdGate(args []string, stdout, stderr io.Writer) int {
	start := time.Now()
	fs := flag.NewFlagSet("gate", flag.ContinueOnError)
	fs.SetOutput(stderr)
	g := addGlobalFlags(fs)
	baseRef := fs.String("base", "", "Base git ref for diff (<ref>...HEAD)")
	staged := fs.Bool("staged", false, "Inspect staged changes (--cached)")
	provOut := fs.String("provenance-out", "", "Write machine-readable provenance JSON to path")
	if err := parseFlags(fs, args); err != nil {
		return model.ExitOperational
	}
	target, cfg, failOn, err := loadConfigAndTarget(g, fs.Arg(0))
	if err != nil {
		fmt.Fprintf(stderr, "secopt gate: %v\n", err)
		return model.ExitOperational
	}
	res, err := gate.Run(context.Background(), gate.Options{Root: target, BaseRef: *baseRef, Staged: *staged})
	if err != nil {
		fmt.Fprintf(stderr, "secopt gate: %v\n", err)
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
			fmt.Fprintf(stderr, "secopt gate: write provenance: %v\n", err)
			return model.ExitOperational
		}
	}

	r := model.Report{
		ToolVersion: model.ToolVersion, Author: model.Author, Command: "gate", Target: filepath.ToSlash(target),
		Timestamp: time.Now().UTC().Format(time.RFC3339), DurationMs: time.Since(start).Milliseconds(),
		RiskTier: res.RiskTier, Tampered: res.Tampered, Summary: sum, Findings: findings, ExitCode: exitCode,
	}
	return emitReport(r, g, stdout, stderr)
}

func cmdLive(args []string, stdout, stderr io.Writer) int {
	start := time.Now()
	fs := flag.NewFlagSet("live", flag.ContinueOnError)
	fs.SetOutput(stderr)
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
	allowPrivate := fs.Bool("allow-private", false, "Allow probing loopback/private/link-local targets (local staging only)")
	confirmTarget := fs.Bool("confirm-target", false, "Confirm authorization to probe sensitive paths (/.env, /.git/HEAD, /_/)")
	if err := parseFlags(fs, args); err != nil {
		return model.ExitOperational
	}
	rawURL := fs.Arg(0)
	if rawURL == "" {
		fmt.Fprintln(stderr, "secopt live: target URL is required")
		return model.ExitOperational
	}
	failOn := model.SevHigh
	if g.failOn != "" {
		p, ok := model.ParseSeverity(g.failOn)
		if !ok {
			fmt.Fprintf(stderr, "secopt live: invalid --fail-on %q\n", g.failOn)
			return model.ExitOperational
		}
		failOn = p
	}
	findings, err := livecheck.Run(context.Background(), livecheck.Options{
		TargetURL: rawURL, HealthPath: *healthPath, OGPath: *ogPath, MediaPath: *mediaPath,
		AdminPath: *adminPath, ExpectCFAccess: *expectCF, SkipDNS: *skipDNS, SkipHealth: *skipHealth,
		StrictWAF: *strictWAF, DNSServer: *dnsServer, AllowPrivate: *allowPrivate, ConfirmTarget: *confirmTarget,
	})
	if err != nil {
		fmt.Fprintf(stderr, "secopt live: %v\n", err)
		return model.ExitOperational
	}
	exitCode := model.DetermineExitCode(findings, failOn, false)
	r := model.Report{
		ToolVersion: model.ToolVersion, Author: model.Author, Command: "live", Target: rawURL,
		Timestamp: time.Now().UTC().Format(time.RFC3339), DurationMs: time.Since(start).Milliseconds(),
		Summary: model.Summarize(findings), Findings: findings, ExitCode: exitCode,
	}
	return emitReport(r, g, stdout, stderr)
}

func cmdFix(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("fix", flag.ContinueOnError)
	fs.SetOutput(stderr)
	g := addGlobalFlags(fs)
	dryRun := fs.Bool("dry-run", true, "Preview unified diffs without modifying files")
	apply := fs.Bool("apply", false, "Apply deterministic safe fixes atomically")
	allowDelete := fs.Bool("allow-delete", false, "Permanently delete sourcemaps instead of moving to .secopt-backup/")
	only := fs.String("only", "", "Limit fixes by fix ID or rule ID (comma-separated)")
	if err := parseFlags(fs, args); err != nil {
		return model.ExitOperational
	}
	target, cfg, _, err := loadConfigAndTarget(g, fs.Arg(0))
	if err != nil {
		fmt.Fprintf(stderr, "secopt fix: %v\n", err)
		return model.ExitOperational
	}
	shouldApply := *apply
	if !*dryRun && !*apply {
		shouldApply = false
	}
	entries, err := walker.Walk(target, walker.WalkOptions{MaxFileBytes: cfg.MaxFileBytes, IgnorePaths: cfg.IgnorePaths, ReadContent: true, IncludeBuild: true})
	if err != nil {
		fmt.Fprintf(stderr, "secopt fix: %v\n", err)
		return model.ExitOperational
	}
	changes, err := autofix.Run(autofix.Options{Root: target, Apply: shouldApply, AllowDelete: *allowDelete, Only: toUpperSet(splitCSV(*only))}, entries)
	if err != nil {
		fmt.Fprintf(stderr, "secopt fix: %v\n", err)
		return model.ExitOperational
	}
	if strings.ToLower(g.format) == "json" {
		data, _ := json.MarshalIndent(changes, "", "  ")
		data = append(data, '\n')
		if g.outPath != "" {
			if err := atomicWriteReport(g.outPath, data); err != nil {
				fmt.Fprintf(stderr, "secopt fix: %v\n", err)
				return model.ExitOperational
			}
			return model.ExitOK
		}
		_, _ = stdout.Write(data)
		return model.ExitOK
	}
	if len(changes) == 0 {
		fmt.Fprintln(stdout, "No deterministic auto-fixes applicable.")
		return model.ExitOK
	}
	mode := "DRY-RUN"
	if shouldApply {
		mode = "APPLIED"
	}
	for _, c := range changes {
		fmt.Fprintf(stdout, "[%s] %s (%s) %s -> %s\n", mode, c.FixID, c.RuleID, c.Action, c.File)
		if c.Note != "" {
			fmt.Fprintf(stdout, "  note: %s\n", c.Note)
		}
		if c.Diff != "" {
			fmt.Fprint(stdout, c.Diff)
		}
	}
	if !shouldApply && len(changes) > 0 {
		fmt.Fprintln(stdout, "Run again with --apply to write changes atomically.")
	}
	return model.ExitOK
}

func cmdScaffold(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("scaffold", flag.ContinueOnError)
	fs.SetOutput(stderr)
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
		fmt.Fprintf(stderr, "secopt scaffold: %v\n", err)
		return model.ExitOperational
	}
	for _, p := range written {
		fmt.Fprintf(stdout, "Generated: %s\n", filepath.ToSlash(p))
	}
	return model.ExitOK
}

func cmdVerifyHash(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("verify-hash", flag.ContinueOnError)
	fs.SetOutput(stderr)
	expected := fs.String("sha256", "", "Expected 64-char hex SHA-256 digest")
	checksumsPath := fs.String("checksums", "", "Path to checksums.txt file")
	if err := parseFlags(fs, args); err != nil {
		return model.ExitOperational
	}
	target := fs.Arg(0)
	if target == "" {
		fmt.Fprintln(stderr, "secopt verify-hash: target file is required")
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
			fmt.Fprintf(stderr, "secopt verify-hash: %v\n", hashErr)
			return model.ExitOperational
		}
		fmt.Fprintf(stdout, "%s  %s\n", sum, filepath.Base(target))
		return model.ExitOK
	}
	if err != nil {
		fmt.Fprintf(stderr, "secopt verify-hash: FAIL: %v\n", err)
		return model.ExitFindings
	}
	fmt.Fprintf(stdout, "OK: %s SHA-256 verified (constant-time)\n", filepath.Base(target))
	return model.ExitOK
}

func cmdHook(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("hook", flag.ContinueOnError)
	fs.SetOutput(stderr)
	event := fs.String("event", "pre", "Hook event: pre|post|stop")
	host := fs.String("host", "auto", "Host format: auto|agy|claude|gemini|codex|portable|git")
	blockOn := fs.String("block-on", "critical", "Blocking severity threshold: critical|high")
	if err := parseFlags(fs, args); err != nil {
		return model.ExitOperational
	}
	sev, ok := model.ParseSeverity(*blockOn)
	if !ok || sev == "" {
		fmt.Fprintf(stderr, "secopt hook: invalid --block-on value %q (want critical|high|medium|low|info)\n", *blockOn)
		return model.ExitOperational
	}
	if err := hook.Handle(context.Background(), os.Stdin, stdout, hook.Options{Event: *event, Host: *host, BlockOn: sev}); err != nil {
		_, _ = stdout.Write([]byte("{}\n"))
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

func cmdRules(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("rules", flag.ContinueOnError)
	fs.SetOutput(stderr)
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
		_, _ = stdout.Write(append(data, '\n'))
	case "md", "markdown":
		fmt.Fprintln(stdout, "| Rule ID | Legacy Alias | Category | Severity | Languages | Title |")
		fmt.Fprintln(stdout, "|---|---|---|---|---|---|")
		for _, m := range filtered {
			ls := make([]string, 0, len(m.Languages))
			for _, l := range m.Languages {
				ls = append(ls, string(l))
			}
			fmt.Fprintf(stdout, "| `%s` | `%s` | %s | %s | %s | %s |\n",
				m.ID, m.LegacyAlias, m.Category, m.Severity, strings.Join(ls, ", "), m.Title)
		}
	default:
		for _, m := range filtered {
			alias := ""
			if m.LegacyAlias != "" {
				alias = " (" + m.LegacyAlias + ")"
			}
			fmt.Fprintf(stdout, "%-14s [%-8s] %-9s %s%s\n", m.ID, m.Severity, m.Category, m.Title, alias)
		}
		fmt.Fprintf(stdout, "\nTotal rules listed: %d\n", len(filtered))
	}
	return model.ExitOK
}

func cmdAll(args []string, stdout, stderr io.Writer) int {
	start := time.Now()
	fs := flag.NewFlagSet("all", flag.ContinueOnError)
	fs.SetOutput(stderr)
	g := addGlobalFlags(fs)
	liveURL := fs.String("live", "", "Optional live HTTPS URL to probe as part of full pipeline")
	if err := parseFlags(fs, args); err != nil {
		return model.ExitOperational
	}
	target, cfg, failOn, err := loadConfigAndTarget(g, fs.Arg(0))
	if err != nil {
		fmt.Fprintf(stderr, "secopt all: %v\n", err)
		return model.ExitOperational
	}

	entries, err := walker.Walk(target, walker.WalkOptions{MaxFileBytes: cfg.MaxFileBytes, IgnorePaths: cfg.IgnorePaths, ReadContent: true, IncludeBuild: true})
	if err != nil {
		fmt.Fprintf(stderr, "secopt all: %v\n", err)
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
			fmt.Fprintf(stderr, "secopt all: git gate skipped: %v\n", err)
		}
	}

	if *liveURL != "" {
		lf, err := livecheck.Run(context.Background(), livecheck.Options{TargetURL: *liveURL})
		if err != nil {
			fmt.Fprintf(stderr, "secopt all --live: %v\n", err)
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
	return emitReport(r, g, stdout, stderr)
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
