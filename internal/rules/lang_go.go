package rules

import (
	"go/ast"
	"go/parser"
	"go/token"
	"strconv"
	"strings"

	"github.com/lustresense/secopt/internal/model"
	"github.com/lustresense/secopt/internal/walker"
)

func goRules() []Rule {
	metas := []model.RuleMeta{
		{ID: "GO-001", Category: "sast", Languages: []model.Language{model.LangGo}, Severity: model.SevHigh, Title: "Go AST: shell command execution with dynamic arg", Description: "exec.Command/CommandContext invokes sh/bash/cmd/powershell with non-constant argument.", Remediation: "Execute target binary directly with explicit argument slice.", CWE: "CWE-78"},
		{ID: "GO-002", Category: "sast", Languages: []model.Language{model.LangGo}, Severity: model.SevHigh, Title: "Go AST: SQL query string concatenation/Sprintf", Description: "SQL Query/QueryRow/Exec receives fmt.Sprintf or string concatenation instead of placeholders.", Remediation: "Use parameterized query arguments (?, $1).", CWE: "CWE-89"},
		{ID: "GO-003", Category: "sast", Languages: []model.Language{model.LangGo}, Severity: model.SevHigh, Title: "Go AST: unsafe html/template type cast or text/template HTML", Description: "template.HTML/JS/URL called with dynamic input or text/template used with text/html Content-Type.", Remediation: "Use html/template auto-escaping and sanitize untrusted HTML strictly.", CWE: "CWE-79"},
		{ID: "GO-004", Category: "web", Languages: []model.Language{model.LangGo}, Severity: model.SevMedium, Title: "Go AST: HTTP server missing timeouts (Slowloris DoS)", Description: "http.Server{} lacks ReadHeaderTimeout/ReadTimeout/WriteTimeout or uses bare http.ListenAndServe().", Remediation: "Construct &http.Server{ReadHeaderTimeout: 5*time.Second, ReadTimeout: 15*time.Second, WriteTimeout: 30*time.Second}.", CWE: "CWE-400"},
		{ID: "GO-005", Category: "crypto", Languages: []model.Language{model.LangGo}, Severity: model.SevHigh, Title: "Go AST: insecure tls.Config", Description: "tls.Config sets InsecureSkipVerify: true or MinVersion below TLS 1.2.", Remediation: "Set InsecureSkipVerify: false and MinVersion: tls.VersionTLS12.", CWE: "CWE-295"},
		{ID: "GO-006", Category: "crypto", Languages: []model.Language{model.LangGo}, Severity: model.SevHigh, Title: "Go AST: math/rand used in security-sensitive function", Description: "Function importing/using math/rand operates on secret/token/key/session/nonce/salt identifiers.", Remediation: "Use crypto/rand instead of math/rand.", CWE: "CWE-338"},
		{ID: "GO-007", Category: "crypto", Languages: []model.Language{model.LangGo}, Severity: model.SevHigh, Title: "Go AST: non-constant-time secret comparison", Description: "bytes.Equal or == compares HMAC/signature/token variables directly.", Remediation: "Use crypto/subtle.ConstantTimeCompare.", CWE: "CWE-208"},
		{ID: "GO-008", Category: "sast", Languages: []model.Language{model.LangGo}, Severity: model.SevMedium, Title: "Go AST: unsafe.Pointer or unguarded filepath.Join with HTTP input", Description: "Use of unsafe.Pointer/reflect.SliceHeader or filepath.Join receiving request input without root containment check.", Remediation: "Avoid unsafe memory casts and validate joined paths with SafeJoin/filepath.Rel prefix boundary.", CWE: "CWE-22"},
	}

	rules := make([]Rule, 0, len(metas))
	for _, m := range metas {
		meta := m
		rules = append(rules, fileRule{
			meta: meta,
			check: func(sc *ScanContext, file walker.FileEntry) []model.Finding {
				if file.IsBinary || file.IsTooLarge || len(file.Content) == 0 {
					return nil
				}
				// Parse once per rule check is still super fast for typical Go files, and we never panic on syntax errors.
				fset := token.NewFileSet()
				af, err := parser.ParseFile(fset, file.RelPath, file.Content, 0)
				if err != nil {
					return nil
				}
				srcLines := SplitLines(file.Content)
				switch meta.ID {
				case "GO-001":
					return checkGoASTShell(meta, file, fset, af, srcLines)
				case "GO-002":
					return checkGoASTSQL(meta, file, fset, af, srcLines)
				case "GO-003":
					return checkGoASTTemplate(meta, file, fset, af, srcLines)
				case "GO-004":
					return checkGoASTHTTPServer(meta, file, fset, af, srcLines)
				case "GO-005":
					return checkGoASTTLS(meta, file, fset, af, srcLines)
				case "GO-006":
					return checkGoASTMathRand(meta, file, fset, af, srcLines)
				case "GO-007":
					return checkGoASTTimingCmp(meta, file, fset, af, srcLines)
				case "GO-008":
					return checkGoASTUnsafePath(meta, file, fset, af, srcLines)
				}
				return nil
			},
		})
	}
	return rules
}

func importAliases(af *ast.File, targetPath string) map[string]bool {
	aliases := map[string]bool{}
	for _, imp := range af.Imports {
		p, err := strconv.Unquote(imp.Path.Value)
		if err != nil || p != targetPath {
			continue
		}
		if imp.Name != nil {
			if imp.Name.Name != "_" && imp.Name.Name != "." {
				aliases[imp.Name.Name] = true
			}
		} else {
			parts := strings.Split(p, "/")
			aliases[parts[len(parts)-1]] = true
		}
	}
	return aliases
}

func lineAt(srcLines []string, pos token.Position) string {
	if pos.Line >= 1 && pos.Line <= len(srcLines) {
		return srcLines[pos.Line-1]
	}
	return ""
}

func isConstString(expr ast.Expr) (string, bool) {
	if lit, ok := expr.(*ast.BasicLit); ok && lit.Kind == token.STRING {
		v, err := strconv.Unquote(lit.Value)
		if err == nil {
			return v, true
		}
	}
	return "", false
}

func checkGoASTShell(meta model.RuleMeta, file walker.FileEntry, fset *token.FileSet, af *ast.File, srcLines []string) []model.Finding {
	execAliases := importAliases(af, "os/exec")
	if len(execAliases) == 0 {
		return nil
	}
	var out []model.Finding
	ast.Inspect(af, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		sel, ok := call.Fun.(*ast.SelectorExpr)
		if !ok {
			return true
		}
		id, ok := sel.X.(*ast.Ident)
		if !ok || !execAliases[id.Name] {
			return true
		}
		argStart := -1
		if sel.Sel.Name == "Command" {
			argStart = 0
		} else if sel.Sel.Name == "CommandContext" {
			argStart = 1
		}
		if argStart < 0 || len(call.Args) <= argStart {
			return true
		}
		shellName, isLit := isConstString(call.Args[argStart])
		if !isLit {
			return true
		}
		lower := strings.ToLower(shellName)
		if lower != "sh" && lower != "bash" && lower != "cmd" && lower != "cmd.exe" && lower != "powershell" && lower != "powershell.exe" {
			return true
		}
		// Check if any remaining argument is non-constant.
		for _, a := range call.Args[argStart+1:] {
			if _, ok := isConstString(a); !ok {
				pos := fset.Position(call.Pos())
				out = append(out, makeFinding(meta, file, pos.Line, lineAt(srcLines, pos), ""))
				break
			}
		}
		return true
	})
	return out
}

func checkGoASTSQL(meta model.RuleMeta, file walker.FileEntry, fset *token.FileSet, af *ast.File, srcLines []string) []model.Finding {
	var out []model.Finding
	ast.Inspect(af, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		sel, ok := call.Fun.(*ast.SelectorExpr)
		if !ok {
			return true
		}
		name := sel.Sel.Name
		if name != "Query" && name != "QueryContext" && name != "QueryRow" && name != "QueryRowContext" && name != "Exec" && name != "ExecContext" {
			return true
		}
		argIdx := 0
		if strings.HasSuffix(name, "Context") {
			argIdx = 1
		}
		if len(call.Args) <= argIdx {
			return true
		}
		qArg := call.Args[argIdx]
		if bin, ok := qArg.(*ast.BinaryExpr); ok && bin.Op == token.ADD {
			pos := fset.Position(call.Pos())
			out = append(out, makeFinding(meta, file, pos.Line, lineAt(srcLines, pos), ""))
		} else if inner, ok := qArg.(*ast.CallExpr); ok {
			if isel, ok := inner.Fun.(*ast.SelectorExpr); ok {
				if pkg, ok := isel.X.(*ast.Ident); ok && pkg.Name == "fmt" && isel.Sel.Name == "Sprintf" {
					pos := fset.Position(call.Pos())
					out = append(out, makeFinding(meta, file, pos.Line, lineAt(srcLines, pos), ""))
				}
			}
		}
		return true
	})
	return out
}

func checkGoASTTemplate(meta model.RuleMeta, file walker.FileEntry, fset *token.FileSet, af *ast.File, srcLines []string) []model.Finding {
	htmlAliases := importAliases(af, "html/template")
	textAliases := importAliases(af, "text/template")
	var out []model.Finding
	if len(textAliases) > 0 && strings.Contains(strings.ToLower(string(file.Content)), "text/html") {
		out = append(out, makeFinding(meta, file, 1, "import \"text/template\"", "text/template imported in file handling text/html responses."))
	}
	if len(htmlAliases) == 0 {
		return out
	}
	ast.Inspect(af, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok || len(call.Args) != 1 {
			return true
		}
		sel, ok := call.Fun.(*ast.SelectorExpr)
		if !ok {
			return true
		}
		id, ok := sel.X.(*ast.Ident)
		if !ok || !htmlAliases[id.Name] {
			return true
		}
		if sel.Sel.Name == "HTML" || sel.Sel.Name == "JS" || sel.Sel.Name == "URL" {
			if _, ok := isConstString(call.Args[0]); !ok {
				pos := fset.Position(call.Pos())
				out = append(out, makeFinding(meta, file, pos.Line, lineAt(srcLines, pos), ""))
			}
		}
		return true
	})
	return out
}

func checkGoASTHTTPServer(meta model.RuleMeta, file walker.FileEntry, fset *token.FileSet, af *ast.File, srcLines []string) []model.Finding {
	httpAliases := importAliases(af, "net/http")
	if len(httpAliases) == 0 {
		return nil
	}
	var out []model.Finding
	ast.Inspect(af, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.CompositeLit:
			sel, ok := node.Type.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			id, ok := sel.X.(*ast.Ident)
			if !ok || !httpAliases[id.Name] || sel.Sel.Name != "Server" {
				return true
			}
			hasHeaderTimeout := false
			hasRead := false
			hasWrite := false
			for _, elt := range node.Elts {
				kv, ok := elt.(*ast.KeyValueExpr)
				if !ok {
					continue
				}
				if k, ok := kv.Key.(*ast.Ident); ok {
					switch k.Name {
					case "ReadHeaderTimeout":
						hasHeaderTimeout = true
					case "ReadTimeout":
						hasRead = true
					case "WriteTimeout":
						hasWrite = true
					}
				}
			}
			if !hasHeaderTimeout || !hasRead || !hasWrite {
				pos := fset.Position(node.Pos())
				out = append(out, makeFinding(meta, file, pos.Line, lineAt(srcLines, pos), "http.Server missing ReadHeaderTimeout, ReadTimeout, or WriteTimeout."))
			}
		case *ast.CallExpr:
			sel, ok := node.Fun.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			id, ok := sel.X.(*ast.Ident)
			if !ok || !httpAliases[id.Name] {
				return true
			}
			if sel.Sel.Name == "ListenAndServe" || sel.Sel.Name == "ListenAndServeTLS" {
				pos := fset.Position(node.Pos())
				out = append(out, makeFinding(meta, file, pos.Line, lineAt(srcLines, pos), "Bare http.ListenAndServe* lacks explicit server timeouts."))
			}
		}
		return true
	})
	return out
}

func checkGoASTTLS(meta model.RuleMeta, file walker.FileEntry, fset *token.FileSet, af *ast.File, srcLines []string) []model.Finding {
	tlsAliases := importAliases(af, "crypto/tls")
	if len(tlsAliases) == 0 {
		return nil
	}
	var out []model.Finding
	ast.Inspect(af, func(n ast.Node) bool {
		lit, ok := n.(*ast.CompositeLit)
		if !ok {
			return true
		}
		sel, ok := lit.Type.(*ast.SelectorExpr)
		if !ok {
			return true
		}
		id, ok := sel.X.(*ast.Ident)
		if !ok || !tlsAliases[id.Name] || sel.Sel.Name != "Config" {
			return true
		}
		for _, elt := range lit.Elts {
			kv, ok := elt.(*ast.KeyValueExpr)
			if !ok {
				continue
			}
			k, ok := kv.Key.(*ast.Ident)
			if !ok {
				continue
			}
			if k.Name == "InsecureSkipVerify" {
				if v, ok := kv.Value.(*ast.Ident); ok && v.Name == "true" {
					pos := fset.Position(kv.Pos())
					out = append(out, makeFinding(meta, file, pos.Line, lineAt(srcLines, pos), "tls.Config sets InsecureSkipVerify: true."))
				}
			}
			if k.Name == "MinVersion" {
				if vs, ok := kv.Value.(*ast.SelectorExpr); ok {
					if vs.Sel.Name == "VersionTLS10" || vs.Sel.Name == "VersionTLS11" || vs.Sel.Name == "VersionSSL30" {
						pos := fset.Position(kv.Pos())
						out = append(out, makeFinding(meta, file, pos.Line, lineAt(srcLines, pos), "tls.Config MinVersion permits TLS < 1.2."))
					}
				}
			}
		}
		return true
	})
	return out
}

func checkGoASTMathRand(meta model.RuleMeta, file walker.FileEntry, fset *token.FileSet, af *ast.File, srcLines []string) []model.Finding {
	mrAliases := importAliases(af, "math/rand")
	for k, v := range importAliases(af, "math/rand/v2") {
		mrAliases[k] = v
	}
	if len(mrAliases) == 0 {
		return nil
	}
	var out []model.Finding
	for _, decl := range af.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Body == nil {
			continue
		}
		isSecCtx := reSecretIdent.MatchString(fn.Name.Name)
		var callPos token.Position
		usedRand := false
		ast.Inspect(fn.Body, func(n ast.Node) bool {
			switch node := n.(type) {
			case *ast.Ident:
				if reSecretIdent.MatchString(node.Name) {
					isSecCtx = true
				}
			case *ast.CallExpr:
				if sel, ok := node.Fun.(*ast.SelectorExpr); ok {
					if id, ok := sel.X.(*ast.Ident); ok && mrAliases[id.Name] {
						usedRand = true
						callPos = fset.Position(node.Pos())
					}
				}
			}
			return true
		})
		if isSecCtx && usedRand {
			out = append(out, makeFinding(meta, file, callPos.Line, lineAt(srcLines, callPos), ""))
		}
	}
	return out
}

func checkGoASTTimingCmp(meta model.RuleMeta, file walker.FileEntry, fset *token.FileSet, af *ast.File, srcLines []string) []model.Finding {
	bytesAliases := importAliases(af, "bytes")
	var out []model.Finding
	isSensitive := func(e ast.Expr) bool {
		switch v := e.(type) {
		case *ast.Ident:
			lower := strings.ToLower(v.Name)
			return strings.Contains(lower, "sig") || strings.Contains(lower, "hmac") || strings.Contains(lower, "mac") || strings.Contains(lower, "digest") || strings.Contains(lower, "token") || strings.Contains(lower, "secret")
		case *ast.SelectorExpr:
			lower := strings.ToLower(v.Sel.Name)
			return strings.Contains(lower, "sig") || strings.Contains(lower, "hmac") || strings.Contains(lower, "token") || strings.Contains(lower, "secret")
		}
		return false
	}
	isTrivial := func(e ast.Expr) bool {
		if id, ok := e.(*ast.Ident); ok && (id.Name == "nil" || id.Name == "true" || id.Name == "false") {
			return true
		}
		if lit, ok := e.(*ast.BasicLit); ok && (lit.Value == `""` || lit.Value == "0") {
			return true
		}
		return false
	}
	ast.Inspect(af, func(n ast.Node) bool {
		if call, ok := n.(*ast.CallExpr); ok && len(call.Args) == 2 && len(bytesAliases) > 0 {
			if sel, ok := call.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == "Equal" {
				if id, ok := sel.X.(*ast.Ident); ok && bytesAliases[id.Name] {
					if isSensitive(call.Args[0]) || isSensitive(call.Args[1]) {
						pos := fset.Position(call.Pos())
						out = append(out, makeFinding(meta, file, pos.Line, lineAt(srcLines, pos), ""))
					}
				}
			}
		}
		if bin, ok := n.(*ast.BinaryExpr); ok && (bin.Op == token.EQL || bin.Op == token.NEQ) {
			if isTrivial(bin.X) || isTrivial(bin.Y) {
				return true
			}
			// Only flag identifier-to-identifier comparisons where both look sensitive or HMAC/signature.
			if isSensitive(bin.X) && isSensitive(bin.Y) {
				pos := fset.Position(bin.Pos())
				out = append(out, makeFinding(meta, file, pos.Line, lineAt(srcLines, pos), ""))
			}
		}
		return true
	})
	return out
}

func checkGoASTUnsafePath(meta model.RuleMeta, file walker.FileEntry, fset *token.FileSet, af *ast.File, srcLines []string) []model.Finding {
	unsafeAliases := importAliases(af, "unsafe")
	fpAliases := importAliases(af, "path/filepath")
	full := string(file.Content)
	hasGuard := strings.Contains(full, "SafeJoin") || strings.Contains(full, "filepath.Rel") || strings.Contains(full, "strings.HasPrefix") || strings.Contains(full, "filepath.Base")
	var out []model.Finding
	ast.Inspect(af, func(n ast.Node) bool {
		sel, ok := n.(*ast.SelectorExpr)
		if !ok {
			return true
		}
		id, ok := sel.X.(*ast.Ident)
		if !ok {
			return true
		}
		if unsafeAliases[id.Name] && sel.Sel.Name == "Pointer" {
			pos := fset.Position(sel.Pos())
			out = append(out, makeFinding(meta, file, pos.Line, lineAt(srcLines, pos), "unsafe.Pointer bypasses Go memory safety."))
		}
		if sel.Sel.Name == "SliceHeader" && id.Name == "reflect" {
			pos := fset.Position(sel.Pos())
			out = append(out, makeFinding(meta, file, pos.Line, lineAt(srcLines, pos), "reflect.SliceHeader is deprecated and unsafe."))
		}
		if !hasGuard && fpAliases[id.Name] && sel.Sel.Name == "Join" {
			if call, ok := findParentCall(af, sel); ok {
				for _, arg := range call.Args {
					if exprContainsHTTPInput(arg) {
						pos := fset.Position(call.Pos())
						out = append(out, makeFinding(meta, file, pos.Line, lineAt(srcLines, pos), "filepath.Join receives HTTP request input without SafeJoin/prefix containment check."))
						break
					}
				}
			}
		}
		return true
	})
	return out
}

func findParentCall(af *ast.File, target *ast.SelectorExpr) (*ast.CallExpr, bool) {
	var found *ast.CallExpr
	ast.Inspect(af, func(n ast.Node) bool {
		if call, ok := n.(*ast.CallExpr); ok && call.Fun == target {
			found = call
			return false
		}
		return true
	})
	return found, found != nil
}

func exprContainsHTTPInput(e ast.Expr) bool {
	hit := false
	ast.Inspect(e, func(n ast.Node) bool {
		sel, ok := n.(*ast.SelectorExpr)
		if !ok {
			return true
		}
		if sel.Sel.Name == "Path" || sel.Sel.Name == "FormValue" || sel.Sel.Name == "Query" {
			hit = true
			return false
		}
		return true
	})
	return hit
}
