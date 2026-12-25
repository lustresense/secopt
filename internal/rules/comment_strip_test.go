package rules

import (
	"strings"
	"testing"

	"github.com/lustresense/secopt/internal/model"
)

func TestStripMultilineComments_JSTSBlockComment(t *testing.T) {
	input := []string{
		"const a = 1;",
		"/* eval(x) */",
		"/*",
		"  eval(userInput);",
		"*/",
		"const b = 2;",
	}
	got := StripMultilineComments(input, model.LangJSTS)
	if len(got) != len(input) {
		t.Fatalf("line count changed: got %d, want %d", len(got), len(input))
	}
	for _, i := range []int{1, 2, 3, 4} {
		if got[i] != "" {
			t.Errorf("line %d expected empty string, got %q", i+1, got[i])
		}
	}
	findings := DefaultRegistry().ScanSnippet("app.js", []byte(strings.Join(input, "\n")), nil)
	if len(findings) != 0 {
		t.Fatalf("expected 0 findings for JS block-commented eval, got %d: %+v", len(findings), findings)
	}
}

func TestStripMultilineComments_PythonDocstring(t *testing.T) {
	input := []string{
		"def configure():",
		`    """`,
		"    DEBUG = True",
		"    eval(user_input)",
		`    """`,
		"    return False",
	}
	got := StripMultilineComments(input, model.LangPython)
	if len(got) != len(input) {
		t.Fatalf("line count changed: got %d, want %d", len(got), len(input))
	}
	findings := DefaultRegistry().ScanSnippet("settings.py", []byte(strings.Join(input, "\n")), nil)
	for _, f := range findings {
		if f.RuleID == "PY-002" || f.RuleID == "SAST-004" {
			t.Fatalf("unexpected finding inside Python docstring: %+v", f)
		}
	}
}

func TestStripMultilineComments_PythonAssignedTripleQuotedPreserved(t *testing.T) {
	input := []string{
		`q = f"""SELECT * FROM {x}"""`,
		`cursor.execute(q)`,
	}
	got := StripMultilineComments(input, model.LangPython)
	if got[0] != input[0] {
		t.Fatalf("assigned triple-quoted f-string was stripped: got %q", got[0])
	}
}

func TestStripMultilineComments_StringLiteralPreserved(t *testing.T) {
	input := []string{
		`const url = "http://example.com/*not-comment*/";`,
		`const s = '/*also-not-comment*/';`,
		"const t = `http://example.com/*template*/`;",
	}
	got := StripMultilineComments(input, model.LangJSTS)
	for i := range input {
		if got[i] != input[i] {
			t.Errorf("line %d altered: got %q, want %q", i+1, got[i], input[i])
		}
	}
}

func TestStripMultilineComments_HTMLVueSvelteMultiline(t *testing.T) {
	input := []string{
		`<template>`,
		`  <!--`,
		`    <div v-html="userInput"></div>`,
		`    <script src="https://evil.example/a.js"></script>`,
		`  -->`,
		`  <p>safe</p>`,
		`</template>`,
		`<script>`,
		`  /* eval(commented) */`,
		`  const ok = 1;`,
		`</script>`,
	}
	got := StripMultilineComments(input, model.LangJSTS)
	if len(got) != len(input) {
		t.Fatalf("line count changed: got %d, want %d", len(got), len(input))
	}
	for _, i := range []int{1, 2, 3, 4, 8} {
		if got[i] != "" {
			t.Errorf("line %d expected empty string, got %q", i+1, got[i])
		}
	}
	if got[0] != input[0] || got[5] != input[5] || got[9] != input[9] {
		t.Errorf("non-comment lines altered: got=%v", got)
	}
	findings := DefaultRegistry().ScanSnippet("App.vue", []byte(strings.Join(input, "\n")), nil)
	for _, f := range findings {
		if f.RuleID == "JS-001" || f.RuleID == "SAST-010" || f.RuleID == "SAST-004" {
			t.Fatalf("unexpected finding inside Vue comment: %+v", f)
		}
	}
}

func TestStripMultilineComments_HTMLInlineAndStringLiteral(t *testing.T) {
	input := []string{
		`<!-- dead --> <p>live</p> <!-- also dead -->`,
		`<div class="a"></div><!-- trailing`,
		`still comment --><span>after</span>`,
		`const s = "<!-- not a comment -->";`,
		`const t = '<!-- also not a comment -->';`,
	}
	got := StripMultilineComments(input, model.LangJSTS)
	if len(got) != len(input) {
		t.Fatalf("line count changed: got %d, want %d", len(got), len(input))
	}
	if !strings.Contains(got[0], "<p>live</p>") || strings.Contains(got[0], "dead") {
		t.Errorf("line 1 inline HTML comment mishandled: %q", got[0])
	}
	if !strings.Contains(got[1], `<div class="a"></div>`) || strings.Contains(got[1], "trailing") {
		t.Errorf("line 2 trailing HTML comment start mishandled: %q", got[1])
	}
	if !strings.Contains(got[2], "<span>after</span>") || strings.Contains(got[2], "still comment") {
		t.Errorf("line 3 HTML comment end mishandled: %q", got[2])
	}
	if got[3] != input[3] {
		t.Errorf("line 4 string literal altered: got %q, want %q", got[3], input[3])
	}
	if got[4] != input[4] {
		t.Errorf("line 5 string literal altered: got %q, want %q", got[4], input[4])
	}
}

func TestStripMultilineComments_HTMLUnclosedAndUniversal(t *testing.T) {
	input := []string{
		`<root>`,
		`  <!-- unclosed`,
		`  <secret>value</secret>`,
		`</root>`,
	}
	got := StripMultilineComments(input, model.LangUniversal)
	if len(got) != len(input) {
		t.Fatalf("line count changed: got %d, want %d", len(got), len(input))
	}
	if got[0] != input[0] {
		t.Errorf("line 1 altered: %q", got[0])
	}
	for _, i := range []int{1, 2, 3} {
		if got[i] != "" {
			t.Errorf("line %d expected empty string for unclosed HTML comment, got %q", i+1, got[i])
		}
	}
}

