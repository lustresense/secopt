package calibrate

import (
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"

	"github.com/lustresense/secopt/internal/model"
	"github.com/lustresense/secopt/internal/walker"
)

// Calibrate analyzes entries under root and produces a ProjectProfile with detected
// languages, frameworks, infra stacks, monorepo modules, scale, active rule packs,
// and anti-overengineering guidance.
func Calibrate(root string, entries []walker.FileEntry, forceLanguages []string) *model.ProjectProfile {
	absRoot, err := filepath.Abs(filepath.Clean(root))
	if err != nil {
		absRoot = root
	}

	langSet := map[model.Language]bool{}
	fwSet := map[string]bool{}
	infraSet := map[string]bool{}
	moduleRoots := map[string]bool{}
	hasNotebooks := false
	hasHTTPServerHint := false
	hasCmdEntrypoint := false
	hasFrontendFW := false
	hasBackendFW := false
	hasStaticAstroOrHTML := false
	totalFiles := len(entries)
	testFiles := 0

	for _, e := range entries {
		if e.IsTestFile {
			testFiles++
		}
		p := strings.ToLower(e.RelPath)
		base := strings.ToLower(e.Base)
		isRefPath := isNonProdReferencePath(p)
		isTemplate := strings.HasSuffix(base, ".tmpl")

		if e.Language != model.LangUniversal && !e.IsBuildOut && !isTemplate && !(isRefPath && (e.Ext == ".html" || e.Ext == ".htm")) {
			langSet[e.Language] = true
		}

		if e.Ext == ".ipynb" {
			hasNotebooks = true
			langSet[model.LangPython] = true
		}
		if strings.HasPrefix(p, "cmd/") && e.Ext == ".go" {
			hasCmdEntrypoint = true
		}
		if (e.Ext == ".html" || strings.HasSuffix(base, ".astro")) && !isRefPath && !isTemplate {
			hasStaticAstroOrHTML = true
		}

		// Record module roots up to depth 3.
		dir := path.Dir(e.RelPath)
		depth := 0
		if dir != "." {
			depth = strings.Count(dir, "/") + 1
		}
		if depth <= 3 && isModuleManifest(base, p) && !isNonProdManifestRoot(dir, e.IsTestFile) {
			if dir == "." {
				moduleRoots["."] = true
			} else {
				moduleRoots[dir] = true
			}
		}

		// Infra stack fingerprints (skip templates and non-production reference docs/assets).
		if !isTemplate && !isRefPath {
			if strings.HasPrefix(base, "caddyfile") || strings.HasSuffix(base, ".caddy") {
				infraSet["caddy"] = true
				langSet[model.LangInfra] = true
			}
			if strings.Contains(base, "nginx") && strings.HasSuffix(base, ".conf") {
				infraSet["nginx"] = true
				langSet[model.LangInfra] = true
			}
			if strings.HasSuffix(base, ".service") || strings.HasSuffix(base, ".timer") {
				infraSet["systemd"] = true
				langSet[model.LangInfra] = true
			}
			if strings.Contains(base, "cloudflared") && (e.Ext == ".yml" || e.Ext == ".yaml") {
				infraSet["cloudflare-tunnel"] = true
				langSet[model.LangInfra] = true
			}
			if e.Ext == ".tf" || e.Ext == ".tfvars" {
				infraSet["terraform"] = true
				langSet[model.LangInfra] = true
			}
			if base == "vercel.json" {
				infraSet["vercel"] = true
			}
			if base == "netlify.toml" {
				infraSet["netlify"] = true
			}
			if base == "wrangler.toml" {
				infraSet["cloudflare-workers"] = true
			}
			if strings.HasPrefix(base, "dockerfile") {
				infraSet["docker"] = true
				langSet[model.LangShellCI] = true
			}
			if strings.HasPrefix(base, "docker-compose") || base == "compose.yml" || base == "compose.yaml" {
				infraSet["docker-compose"] = true
				langSet[model.LangShellCI] = true
			}
		}
		if strings.Contains(p, ".github/workflows/") {
			infraSet["github-actions"] = true
			langSet[model.LangShellCI] = true
		}
		if base == ".gitlab-ci.yml" {
			infraSet["gitlab-ci"] = true
			langSet[model.LangShellCI] = true
		}
		if strings.Contains(p, "pb_migrations/") || strings.Contains(p, "pb_hooks/") {
			fwSet["pocketbase"] = true
			langSet[model.LangBaaSDB] = true
			hasBackendFW = true
		}
		if strings.Contains(p, "supabase/") {
			fwSet["supabase"] = true
			langSet[model.LangBaaSDB] = true
			hasBackendFW = true
		}
		if base == "schema.prisma" {
			fwSet["prisma"] = true
			langSet[model.LangBaaSDB] = true
		}
		if base == "bun.lock" || base == "bun.lockb" {
			fwSet["bun"] = true
			langSet[model.LangJSTS] = true
		}
		if base == "deno.json" || base == "deno.jsonc" {
			fwSet["deno"] = true
			langSet[model.LangJSTS] = true
		}
		if base == "androidmanifest.xml" {
			fwSet["android"] = true
		}
		if base == "wp-config.php" || strings.Contains(p, "wp-content/") {
			fwSet["wordpress"] = true
			langSet[model.LangPHP] = true
		}
		if base == "cmakeLists.txt" || base == "cmakelists.txt" || base == "meson.build" {
			fwSet["cmake"] = true
			langSet[model.LangCPP] = true
		}

		// Parse manifest contents when available (or read from AbsPath if small).
		content := manifestText(e)
		if content == "" {
			continue
		}
		lower := strings.ToLower(content)

		switch {
		case base == "package.json":
			langSet[model.LangJSTS] = true
			detectJSFrameworks(lower, fwSet)
		case base == "go.mod":
			langSet[model.LangGo] = true
			detectGoFrameworks(lower, fwSet)
		case base == "pyproject.toml" || strings.HasPrefix(base, "requirements") || base == "pipfile" || base == "setup.py":
			langSet[model.LangPython] = true
			detectPythonFrameworks(lower, fwSet)
		case base == "cargo.toml":
			langSet[model.LangRust] = true
			detectRustFrameworks(lower, fwSet)
		case base == "composer.json":
			langSet[model.LangPHP] = true
			detectPHPFrameworks(lower, fwSet)
		case base == "pom.xml" || strings.HasPrefix(base, "build.gradle"):
			langSet[model.LangJVM] = true
			detectJVMFrameworks(lower, fwSet)
		case strings.HasSuffix(base, ".csproj") || strings.HasSuffix(base, ".sln"):
			langSet[model.LangDotNet] = true
			detectDotNetFrameworks(lower, fwSet)
		case base == "gemfile":
			langSet[model.LangRuby] = true
			detectRubyFrameworks(lower, fwSet)
		case base == "schema.prisma":
			if strings.Contains(lower, "sqlite") {
				fwSet["sqlite"] = true
			}
			if strings.Contains(lower, "postgresql") {
				fwSet["postgres"] = true
			}
			if strings.Contains(lower, "mysql") {
				fwSet["mysql"] = true
			}
		case e.Language == model.LangGo && !e.IsTestFile:
			if hasGoHTTPServerHandler(content) {
				hasHTTPServerHint = true
			}
		}

		// Lightweight content hints for DB/BaaS inside source/migrations.
		if e.Language == model.LangBaaSDB || strings.HasSuffix(base, ".sql") {
			if strings.Contains(lower, "sqlite") || strings.Contains(lower, "pragma ") {
				fwSet["sqlite"] = true
			}
			if strings.Contains(lower, "row level security") {
				fwSet["supabase"] = true
			}
		}
	}

	// Explicit language overrides.
	for _, fl := range forceLanguages {
		l := model.Language(strings.ToLower(strings.TrimSpace(fl)))
		if l != "" {
			langSet[l] = true
		}
	}

	for fw := range fwSet {
		switch fw {
		case "react", "next", "astro", "vue", "nuxt", "svelte", "angular", "vite", "react-native", "flutter":
			hasFrontendFW = true
		case "express", "fastify", "hono", "nestjs", "gin", "echo", "fiber", "chi", "pocketbase",
			"django", "fastapi", "flask", "starlette", "axum", "actix-web", "rocket",
			"laravel", "symfony", "spring-boot", "quarkus", "micronaut", "aspnetcore", "rails", "sinatra", "supabase":
			hasBackendFW = true
		}
	}

	// Build module profiles if >= 2 distinct manifest roots exist.
	modules := buildModules(entries, moduleRoots)
	isMonorepo := len(modules) >= 2

	languages := sortedLanguages(langSet)
	frameworks := sortedStrings(fwSet)
	infraStacks := sortedStrings(infraSet)

	scale := classifyScale(fwSet, infraSet, langSet, hasNotebooks, hasHTTPServerHint, hasCmdEntrypoint, hasFrontendFW, hasBackendFW, hasStaticAstroOrHTML, isMonorepo)
	activePacks := computeActiveRulePacks(languages, frameworks, infraStacks)
	advice := buildAdvice(scale, frameworks, infraStacks)

	return &model.ProjectProfile{
		Root:            filepath.ToSlash(absRoot),
		Languages:       languages,
		Frameworks:      frameworks,
		InfraStacks:     infraStacks,
		Scale:           scale,
		IsMonorepo:      isMonorepo,
		Modules:         modules,
		ActiveRulePacks: activePacks,
		TotalFiles:      totalFiles,
		TestFiles:       testFiles,
		Advice:          advice,
	}
}

func isModuleManifest(base, relLower string) bool {
	switch base {
	case "package.json", "go.mod", "pyproject.toml", "cargo.toml", "composer.json", "pom.xml", "build.gradle", "build.gradle.kts", "gemfile":
		return true
	}
	if strings.HasSuffix(base, ".csproj") {
		return true
	}
	if strings.HasSuffix(path.Dir(relLower), "pb_hooks") {
		return true
	}
	return false
}

func isNonProdManifestRoot(dir string, isTestFile bool) bool {
	if isTestFile {
		return true
	}
	if dir == "." {
		return false
	}
	padded := "/" + strings.ToLower(strings.Trim(strings.ReplaceAll(dir, "\\", "/"), "/")) + "/"
	for _, seg := range []string{"/test/", "/tests/", "/__tests__/", "/testdata/", "/fixtures/", "/example/", "/examples/", "/doc/", "/docs/", "/bench/", "/benchmarks/"} {
		if strings.Contains(padded, seg) {
			return true
		}
	}
	return false
}

func isNonProdReferencePath(relLower string) bool {
	padded := "/" + strings.Trim(strings.ReplaceAll(relLower, "\\", "/"), "/") + "/"
	for _, seg := range []string{"/visual-style/", "/docs/", "/doc/", "/examples/", "/example/", "/testdata/", "/fixtures/", "/bench/", "/benchmarks/", "/templates/"} {
		if strings.Contains(padded, seg) {
			return true
		}
	}
	return false
}

func hasGoHTTPServerHandler(content string) bool {
	for _, line := range strings.Split(content, "\n") {
		t := strings.TrimSpace(line)
		if t == "" || strings.HasPrefix(t, "//") || strings.HasPrefix(t, "/*") || strings.HasPrefix(t, "*") {
			continue
		}
		if strings.Contains(t, "strings.Contains(") || strings.Contains(t, `"http.`) || strings.Contains(t, "`http.") {
			continue
		}
		if strings.Contains(t, "http.ListenAndServe(") ||
			strings.Contains(t, "http.NewServeMux(") ||
			strings.Contains(t, "http.HandleFunc(") {
			return true
		}
	}
	return false
}

func manifestText(e walker.FileEntry) string {
	if len(e.Content) > 0 {
		return string(e.Content)
	}
	if e.IsTooLarge || e.IsBinary || e.AbsPath == "" {
		return ""
	}
	base := strings.ToLower(e.Base)
	if isModuleManifest(base, strings.ToLower(e.RelPath)) || strings.HasPrefix(base, "requirements") || base == "pipfile" || base == "setup.py" || base == "schema.prisma" {
		if e.Size <= 256*1024 {
			if data, err := os.ReadFile(e.AbsPath); err == nil {
				return string(data)
			}
		}
	}
	return ""
}

func detectJSFrameworks(lower string, fw map[string]bool) {
	markers := map[string]string{
		"\"react-native\"":  "react-native",
		"\"react\"":         "react",
		"\"next\"":          "next",
		"\"astro\"":         "astro",
		"\"vue\"":           "vue",
		"\"nuxt\"":          "nuxt",
		"\"svelte\"":        "svelte",
		"\"@angular/core\"": "angular",
		"\"express\"":       "express",
		"\"fastify\"":       "fastify",
		"\"hono\"":          "hono",
		"\"@nestjs/core\"":  "nestjs",
		"\"vite\"":          "vite",
		"\"@prisma/client\"": "prisma",
		"\"@supabase/supabase-js\"": "supabase",
		"\"pocketbase\"":    "pocketbase",
	}
	for k, v := range markers {
		if strings.Contains(lower, k) {
			fw[v] = true
		}
	}
}

func detectGoFrameworks(lower string, fw map[string]bool) {
	markers := map[string]string{
		"github.com/gin-gonic/gin":       "gin",
		"github.com/labstack/echo":       "echo",
		"github.com/gofiber/fiber":       "fiber",
		"github.com/go-chi/chi":          "chi",
		"github.com/pocketbase/pocketbase": "pocketbase",
	}
	for k, v := range markers {
		if strings.Contains(lower, k) {
			fw[v] = true
		}
	}
}

func detectPythonFrameworks(lower string, fw map[string]bool) {
	markers := map[string]string{
		"django":     "django",
		"fastapi":    "fastapi",
		"flask":      "flask",
		"starlette":  "starlette",
		"torch":      "torch",
		"tensorflow": "tensorflow",
		"numpy":      "numpy",
		"sklearn":    "sklearn",
		"scikit-learn": "sklearn",
		"pydantic":   "pydantic",
		"sqlalchemy": "sqlalchemy",
	}
	for k, v := range markers {
		if strings.Contains(lower, k) {
			fw[v] = true
		}
	}
}

func detectRustFrameworks(lower string, fw map[string]bool) {
	markers := map[string]string{
		"axum":      "axum",
		"actix-web": "actix-web",
		"rocket":    "rocket",
		"tokio":     "tokio",
		"reqwest":   "reqwest",
		"sqlx":      "sqlx",
		"diesel":    "diesel",
	}
	for k, v := range markers {
		if strings.Contains(lower, k) {
			fw[v] = true
		}
	}
}

func detectPHPFrameworks(lower string, fw map[string]bool) {
	if strings.Contains(lower, "laravel/framework") {
		fw["laravel"] = true
	}
	if strings.Contains(lower, "symfony/") {
		fw["symfony"] = true
	}
	if strings.Contains(lower, "wordpress") {
		fw["wordpress"] = true
	}
}

func detectJVMFrameworks(lower string, fw map[string]bool) {
	if strings.Contains(lower, "spring-boot") {
		fw["spring-boot"] = true
	}
	if strings.Contains(lower, "quarkus") {
		fw["quarkus"] = true
	}
	if strings.Contains(lower, "micronaut") {
		fw["micronaut"] = true
	}
	if strings.Contains(lower, "com.android.") {
		fw["android"] = true
	}
}

func detectDotNetFrameworks(lower string, fw map[string]bool) {
	if strings.Contains(lower, "microsoft.aspnetcore") || strings.Contains(lower, "microsoft.net.sdk.web") {
		fw["aspnetcore"] = true
	}
	if strings.Contains(lower, "entityframeworkcore") {
		fw["efcore"] = true
	}
	if strings.Contains(lower, "newtonsoft.json") {
		fw["newtonsoft"] = true
	}
}

func detectRubyFrameworks(lower string, fw map[string]bool) {
	if strings.Contains(lower, "rails") {
		fw["rails"] = true
	}
	if strings.Contains(lower, "sinatra") {
		fw["sinatra"] = true
	}
	if strings.Contains(lower, "devise") {
		fw["devise"] = true
	}
}

func buildModules(entries []walker.FileEntry, moduleRoots map[string]bool) []model.ModuleProfile {
	if len(moduleRoots) < 2 {
		return nil
	}
	roots := sortedStrings(moduleRoots)
	// Avoid duplicating nested pb_hooks inside root if root is already a manifest only?
	// Keep distinct manifest roots cleanly sorted.
	mods := make([]model.ModuleProfile, 0, len(roots))
	for _, r := range roots {
		langSet := map[model.Language]bool{}
		fwSet := map[string]bool{}
		count := 0
		for _, e := range entries {
			if !belongsToModule(e.RelPath, r, roots) {
				continue
			}
			count++
			if e.Language != model.LangUniversal && !e.IsBuildOut {
				langSet[e.Language] = true
			}
			c := strings.ToLower(manifestText(e))
			base := strings.ToLower(e.Base)
			switch {
			case base == "package.json":
				detectJSFrameworks(c, fwSet)
			case base == "go.mod":
				detectGoFrameworks(c, fwSet)
			case base == "pyproject.toml" || strings.HasPrefix(base, "requirements"):
				detectPythonFrameworks(c, fwSet)
			case base == "cargo.toml":
				detectRustFrameworks(c, fwSet)
			case base == "composer.json":
				detectPHPFrameworks(c, fwSet)
			case base == "pom.xml" || strings.HasPrefix(base, "build.gradle"):
				detectJVMFrameworks(c, fwSet)
			case strings.HasSuffix(base, ".csproj"):
				detectDotNetFrameworks(c, fwSet)
			case base == "gemfile":
				detectRubyFrameworks(c, fwSet)
			}
			if strings.Contains(strings.ToLower(e.RelPath), "pb_hooks") {
				fwSet["pocketbase"] = true
				langSet[model.LangBaaSDB] = true
			}
		}
		if count == 0 {
			continue
		}
		mScale := model.ScaleLibrary
		if fwSet["torch"] || fwSet["tensorflow"] {
			mScale = model.ScaleMLAI
		} else if fwSet["pocketbase"] || fwSet["fastapi"] || fwSet["django"] || fwSet["flask"] || fwSet["express"] || fwSet["gin"] || fwSet["axum"] || fwSet["spring-boot"] || fwSet["laravel"] {
			mScale = model.ScaleAPIBackend
		} else if fwSet["astro"] || fwSet["react"] || fwSet["next"] || fwSet["vue"] || fwSet["svelte"] {
			mScale = model.ScaleStaticSite
		}
		mods = append(mods, model.ModuleProfile{
			Path:       r,
			Languages:  sortedLanguages(langSet),
			Frameworks: sortedStrings(fwSet),
			Scale:      mScale,
			FileCount:  count,
		})
	}
	return mods
}

func belongsToModule(rel, modRoot string, allRoots []string) bool {
	if modRoot != "." && rel != modRoot && !strings.HasPrefix(rel, modRoot+"/") {
		return false
	}
	// Ensure we assign to the most specific (longest) matching module root.
	for _, other := range allRoots {
		if other == modRoot || other == "." {
			continue
		}
		if len(other) > len(modRoot) || modRoot == "." {
			if rel == other || strings.HasPrefix(rel, other+"/") {
				return false
			}
		}
	}
	return true
}

func classifyScale(
	fw, infra map[string]bool,
	langs map[model.Language]bool,
	hasNotebooks, hasHTTPServer, hasCmd, hasFrontend, hasBackend, hasStatic, isMonorepo bool,
) model.ScaleProfile {
	if (fw["torch"] || fw["tensorflow"] || hasNotebooks) && langs[model.LangPython] {
		return model.ScaleMLAI
	}
	if fw["android"] || fw["react-native"] || fw["flutter"] {
		return model.ScaleMobileApp
	}
	hasVPSInfra := infra["caddy"] || infra["nginx"] || infra["systemd"] || infra["cloudflare-tunnel"]
	if (hasFrontend || hasStatic) && (fw["pocketbase"] || fw["sqlite"]) && hasVPSInfra {
		return model.ScaleSingleVPS
	}
	if hasFrontend && hasBackend {
		if isMonorepo {
			return model.ScaleMonorepo
		}
		return model.ScaleFullstack
	}
	if isMonorepo {
		return model.ScaleMonorepo
	}
	if (hasFrontend || hasStatic) && !hasBackend && !hasHTTPServer {
		return model.ScaleStaticSite
	}
	if hasCmd && !hasHTTPServer && !hasBackend {
		return model.ScaleCLITool
	}
	if hasBackend || hasHTTPServer {
		return model.ScaleAPIBackend
	}
	return model.ScaleLibrary
}

func computeActiveRulePacks(langs []model.Language, frameworks, infra []string) []string {
	packs := []string{"universal_sast", "universal_crypto", "universal_secrets"}
	for _, l := range langs {
		switch l {
		case model.LangJSTS:
			packs = append(packs, "lang_js_ts")
		case model.LangGo:
			packs = append(packs, "lang_go")
		case model.LangPython:
			packs = append(packs, "lang_python")
		case model.LangRust:
			packs = append(packs, "lang_rust")
		case model.LangPHP:
			packs = append(packs, "lang_php")
		case model.LangJVM:
			packs = append(packs, "lang_jvm")
		case model.LangDotNet:
			packs = append(packs, "lang_dotnet")
		case model.LangRuby:
			packs = append(packs, "lang_ruby")
		case model.LangCPP:
			packs = append(packs, "lang_cpp")
		case model.LangBaaSDB:
			packs = append(packs, "lang_baas_db")
		case model.LangInfra:
			packs = append(packs, "infra_audit")
		}
	}
	if len(infra) > 0 && !contains(packs, "infra_audit") {
		packs = append(packs, "infra_audit")
	}
	if len(langs) >= 1 && (len(infra) > 0 || len(frameworks) > 0) {
		packs = append(packs, "crossfile")
	}
	sort.Strings(packs)
	return packs
}

func buildAdvice(scale model.ScaleProfile, frameworks, infra []string) model.AntiOverengineeringAdvice {
	a := model.AntiOverengineeringAdvice{
		AutoByStack: []string{
			"Go RE2 / AST linear-time deterministic scanning (zero ReDoS, zero LLM egress)",
			"HTTPS TLS 1.2+ transport via edge/framework defaults",
		},
		MustManual: []string{
			"Commit zero secrets (.env, PEM keys, API tokens, tracked binaries)",
			"Keep dependencies pinned with frozen lockfiles and SHA-256 verification",
			"Run secopt gate pre-commit / in CI with exit code 3 anti-tamper enabled",
		},
		Optional: []string{
			"SARIF upload to GitHub Code Scanning for team visibility",
			"Scheduled livecheck HTTP/TLS/DNS monitoring against production domain",
		},
		SkipBloat: []string{},
	}

	switch scale {
	case model.ScaleStaticSite:
		a.AutoByStack = append(a.AutoByStack, "CDN edge caching & TLS termination", "Zero server-side SQL/session attack surface")
		a.MustManual = append(a.MustManual, "CSP + security headers + OG CORP cross-origin exception", "robots.txt admin/AI crawler denylist + 404 noindex", "Strip source maps & esbuild console/debugger drop")
		a.SkipBloat = append(a.SkipBloat, "Kubernetes / service mesh / WAF worker bouncers", "Distributed tracing / ELK / SIEM", "Database encryption-at-rest & Redis rate limiters")
	case model.ScaleSingleVPS:
		a.AutoByStack = append(a.AutoByStack, "SQLite WAL & parameterized queries", "Cloudflare edge TLS + Universal SSL")
		a.MustManual = append(a.MustManual, "trustedProxy.headers matching X-Real-IP", "Cloudflare Zero Trust Access on /admin* & /api/*admin*", "Offsite backup covering BOTH data.db (.backup) AND pb_data/storage/", "Loopback bind 127.0.0.1 + non-root systemd sandbox")
		a.SkipBloat = append(a.SkipBloat, "CrowdSec Cloudflare Worker Bouncer on Free Plan (100k req/day limit + ~200 MB RAM)", "Kubernetes / Kafka / Redis cluster", "ELK stack / heavyweight SIEM", "Email Obfuscation on SSR React/Astro")
	case model.ScaleCLITool, model.ScaleLibrary:
		a.AutoByStack = append(a.AutoByStack, "Zero network listener attack surface", "Local deterministic execution")
		a.MustManual = append(a.MustManual, "Path containment (SafeJoin) & no shell string invocation", "Constant-time hash/checksum verification", "Minimal dependency footprint & reproducible builds")
		a.SkipBloat = append(a.SkipBloat, "WAF / DDoS edge layers / CSRF tokens", "Reverse proxy hardening & HSTS", "Multi-region HA databases")
	case model.ScaleMLAI:
		a.AutoByStack = append(a.AutoByStack, "Python virtual environment isolation")
		a.MustManual = append(a.MustManual, "weights_only=True on torch.load & ban unsafe pickle/joblib on untrusted models", "Pin ML dependencies & verify dataset/model checksums", "Sanitize prompt/notebook outputs before committing")
		a.SkipBloat = append(a.SkipBloat, "Web-CMS rules (PocketBase/WordPress/robots.txt)", "Heavy enterprise IAM when running local experiments")
	default:
		a.AutoByStack = append(a.AutoByStack, "Framework CSRF/ORM parameterization defaults (verify not disabled)")
		a.MustManual = append(a.MustManual, "Strict server-side authn/authz & trusted proxy config", "Rate limiting with atomic shared/bounded state", "Security headers, strict CSP & secret rotation")
		a.SkipBloat = append(a.SkipBloat, "Multi-cluster service mesh before traffic warrants it", "Custom home-grown cryptography")
	}

	if contains(infra, "cloudflare-tunnel") {
		a.SkipBloat = append(a.SkipBloat, "Public open inbound TCP ports 80/443 on origin VPS when Tunnel is active")
	}
	if contains(frameworks, "pocketbase") {
		a.MustManual = append(a.MustManual, "Block public /_/* PocketBase superuser UI at reverse proxy")
	}
	return a
}

func sortedLanguages(m map[model.Language]bool) []model.Language {
	out := make([]model.Language, 0, len(m))
	for l := range m {
		out = append(out, l)
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

func sortedStrings(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for s := range m {
		out = append(out, s)
	}
	sort.Strings(out)
	return out
}

func contains(list []string, target string) bool {
	for _, s := range list {
		if s == target {
			return true
		}
	}
	return false
}
