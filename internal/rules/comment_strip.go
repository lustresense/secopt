package rules

import (
	"strings"

	"github.com/lustresense/secopt/internal/model"
)

// StripMultilineComments returns a new slice of the exact same length as lines
// (preserving 1-based line numbers) with multiline block comments and Python
// standalone docstrings neutralized so regex line rules do not report false
// positives inside comments or docstrings.
func StripMultilineComments(lines []string, lang model.Language) []string {
	if len(lines) == 0 {
		return []string{}
	}
	switch lang {
	case model.LangJSTS,
		model.LangPHP,
		model.LangDotNet,
		model.LangRuby:
		return stripHTMLBlockComments(stripCStyleBlockComments(lines, lang))
	case model.LangGo,
		model.LangRust,
		model.LangJVM,
		model.LangCPP,
		model.LangBaaSDB:
		return stripCStyleBlockComments(lines, lang)
	case model.LangPython:
		return stripPythonDocstrings(lines)
	case model.LangUniversal:
		return stripHTMLBlockComments(lines)
	default:
		out := make([]string, len(lines))
		copy(out, lines)
		return out
	}
}

func stripCStyleBlockComments(lines []string, lang model.Language) []string {
	out := make([]string, len(lines))
	inBlock := false
	var quote byte // 0, '"', '\'', or '`'

	for idx, line := range lines {
		n := len(line)
		buf := make([]byte, n)
		inLineComment := false
		escaped := false

		for i := 0; i < n; i++ {
			ch := line[i]

			if inBlock {
				if ch == '*' && i+1 < n && line[i+1] == '/' {
					buf[i] = ' '
					buf[i+1] = ' '
					i++
					inBlock = false
					continue
				}
				buf[i] = ' '
				continue
			}

			if inLineComment {
				buf[i] = ch
				continue
			}

			if quote != 0 {
				buf[i] = ch
				if escaped {
					escaped = false
					continue
				}
				if ch == '\\' && !(lang == model.LangGo && quote == '`') {
					escaped = true
					continue
				}
				if ch == quote {
					quote = 0
				}
				continue
			}

			if ch == '/' && i+1 < n && line[i+1] == '/' {
				buf[i] = ch
				buf[i+1] = line[i+1]
				i++
				inLineComment = true
				continue
			}

			if lang == model.LangPHP && ch == '#' && !(i+1 < n && line[i+1] == '[') {
				buf[i] = ch
				inLineComment = true
				continue
			}

			if ch == '/' && i+1 < n && line[i+1] == '*' {
				buf[i] = ' '
				buf[i+1] = ' '
				i++
				inBlock = true
				continue
			}

			if ch == '"' || ch == '\'' || ch == '`' {
				quote = ch
				buf[i] = ch
				continue
			}

			buf[i] = ch
		}

		if quote != 0 && quote != '`' && !escaped {
			quote = 0
		}

		s := string(buf)
		if strings.TrimSpace(s) == "" {
			out[idx] = ""
		} else {
			out[idx] = s
		}
	}

	return out
}

func stripPythonDocstrings(lines []string) []string {
	out := make([]string, len(lines))
	inDoc := false
	docDelim := ""

	for idx, line := range lines {
		if inDoc {
			end := findUnescapedDelim(line, 0, docDelim)
			if end < 0 {
				out[idx] = ""
				continue
			}
			inDoc = false
			rest := line[end+3:]
			docDelim = ""
			if strings.TrimSpace(rest) == "" {
				out[idx] = ""
			} else {
				out[idx] = strings.Repeat(" ", end+3) + rest
			}
			continue
		}

		trimmed := strings.TrimLeft(line, " \t")
		lead := len(line) - len(trimmed)

		delim, offset := matchStandalonePyDocstringStart(trimmed)
		if delim == "" {
			out[idx] = line
			continue
		}

		searchFrom := lead + offset + 3
		end := findUnescapedDelim(line, searchFrom, delim)
		if end < 0 {
			inDoc = true
			docDelim = delim
			out[idx] = ""
			continue
		}

		rest := line[end+3:]
		if strings.TrimSpace(rest) == "" {
			out[idx] = ""
		} else {
			out[idx] = strings.Repeat(" ", end+3) + rest
		}
	}

	return out
}

func matchStandalonePyDocstringStart(trimmed string) (delim string, offset int) {
	start := 0
	if len(trimmed) >= 4 && (trimmed[0] == 'r' || trimmed[0] == 'R') {
		start = 1
	}
	if strings.HasPrefix(trimmed[start:], `"""`) {
		return `"""`, start
	}
	if strings.HasPrefix(trimmed[start:], `'''`) {
		return `'''`, start
	}
	return "", 0
}

func findUnescapedDelim(s string, start int, delim string) int {
	pos := start
	for pos < len(s) {
		rel := strings.Index(s[pos:], delim)
		if rel < 0 {
			return -1
		}
		abs := pos + rel
		bs := 0
		for i := abs - 1; i >= start && s[i] == '\\'; i-- {
			bs++
		}
		if bs%2 == 0 {
			return abs
		}
		pos = abs + 1
	}
	return -1
}

// stripHTMLBlockComments neutralizes HTML/XML/Vue/Svelte <!-- ... --> comments
// while preserving slice length (1-based line numbers) and quoted string literals.
func stripHTMLBlockComments(lines []string) []string {
	// Fast path: avoid allocating a new slice if no line contains "<!--".
	hasStart := false
	for _, line := range lines {
		if strings.Contains(line, "<!--") {
			hasStart = true
			break
		}
	}
	if !hasStart {
		return lines
	}

	out := make([]string, len(lines))
	inComment := false
	var quote byte // 0, '"', '\'', or '`'

	for idx, line := range lines {
		n := len(line)
		buf := make([]byte, n)
		escaped := false

		for i := 0; i < n; i++ {
			ch := line[i]

			if inComment {
				if ch == '-' && i+2 < n && line[i+1] == '-' && line[i+2] == '>' {
					buf[i] = ' '
					buf[i+1] = ' '
					buf[i+2] = ' '
					i += 2
					inComment = false
					continue
				}
				buf[i] = ' '
				continue
			}

			if quote != 0 {
				buf[i] = ch
				if escaped {
					escaped = false
					continue
				}
				if ch == '\\' {
					escaped = true
					continue
				}
				if ch == quote {
					quote = 0
				}
				continue
			}

			if ch == '<' && i+3 < n && line[i+1] == '!' && line[i+2] == '-' && line[i+3] == '-' {
				buf[i] = ' '
				buf[i+1] = ' '
				buf[i+2] = ' '
				buf[i+3] = ' '
				i += 3
				inComment = true
				continue
			}

			if ch == '"' || ch == '\'' || ch == '`' {
				quote = ch
				buf[i] = ch
				continue
			}

			buf[i] = ch
		}

		if quote != 0 && quote != '`' && !escaped {
			quote = 0
		}

		s := string(buf)
		if strings.TrimSpace(s) == "" {
			out[idx] = ""
		} else {
			out[idx] = s
		}
	}

	return out
}

