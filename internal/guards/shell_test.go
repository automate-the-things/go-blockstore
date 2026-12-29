// Copyright (c) 2025 Jeremy Hahn
// Copyright (c) 2025 Automate The Things, LLC
//
// This file is part of go-blockstore.
//
// go-blockstore is dual-licensed:
//
// 1. GNU Affero General Public License v3.0 (AGPL-3.0)
//    See LICENSE file or visit https://www.gnu.org/licenses/agpl-3.0.html
//
// 2. Commercial License
//    Contact licensing@automatethethings.com for commercial licensing options.

package guards

import (
	"fmt"
	"slices"
	"strings"
	"testing"
)

// TestFailOpenReadsPrintedCommands: another file can run what a line prints, so
// a quoted command counts wherever it stands.
func TestFailOpenReadsPrintedCommands(t *testing.T) {
	for _, line := range []string{
		`echo '# example: cmd || true'`,
		`echo "example: cmd || true"`,
		`  printf '%s\\n' 'cmd || :' >&2`,
		`	@echo 'cmd || true'`,
		`cd /x && echo 'cmd || true'; ls`,
		`echo '# quoted' || true`,
		`echo 'cmd || true' | sudo bash -s`,
		`echo 'cmd || true' \`,
		`echo 'cmd || true' > hook`,
		`echo 'cmd || true`,
		`bash <(echo 'cmd || true')`,
		`echo "$(cmd || true)"`,
		"echo \"`cmd || true`\"",
		`printf -v code 'cmd || true'`,
		`sh -c 'cmd || true'`,
		`eval 'cmd || true'`,
		`trap 'cmd || true' EXIT`,
		`ssh host echo 'cmd || true'`,
	} {
		if !isFailOpen(line) {
			t.Errorf("isFailOpen(%q) = false, want true", line)
		}
	}
}

// TestFailOpenReportsAScriptThatPrintsCommands: the script runs nothing that it
// prints, but a workflow can pipe it to a shell.
func TestFailOpenReportsAScriptThatPrintsCommands(t *testing.T) {
	const workflow = "jobs:\n  x:\n    steps:\n      - run: ./print.sh | sh\n"
	for name, tc := range map[string]struct {
		script string
		want   []string
	}{
		"a quoted command":            {"#!/bin/bash\necho 'cmd || true'\n", []string{"print.sh:2"}},
		"a string over two lines":     {"echo 'one\ncmd || true'\n", []string{"print.sh:2"}},
		"a marker on the line":        {"#!/bin/bash\necho 'cmd || true' # guard:fail-open cmd fails when there is nothing to do\n", nil},
		"a marker on the line above":  {"# guard:fail-open cmd fails when there is nothing to do\necho 'cmd || true'\n", nil},
		"a command without a swallow": {"#!/bin/bash\necho 'cmd' # not cmd || true\n", nil},
	} {
		t.Run(name, func(t *testing.T) {
			result, err := FailOpenShell().Scan(newTree(t, map[string]string{"print.sh": tc.script, "ci.yml": workflow}))
			if err != nil {
				t.Fatalf("Scan: %v", err)
			}
			if got := locations(result.Findings); !slices.Equal(got, tc.want) {
				t.Errorf("findings = %v, want %v in %q", got, tc.want, tc.script)
			}
		})
	}
}

// TestFailOpenFollowsAnOpenQuote: a "#" inside a quote that an earlier line
// opened is no comment, and prose never opens such a quote.
func TestFailOpenFollowsAnOpenQuote(t *testing.T) {
	const (
		workflow = "jobs:\n  x:\n    steps:\n"
		comment  = "# not cmd || true\n"
	)
	for name, tc := range map[string]struct {
		file, text string
		want       []string
	}{
		"single quotes":                   {"a.sh", "cmd 'one\n# two' || true\n", []string{"a.sh:2"}},
		"double quotes":                   {"a.sh", "cmd \"one\n# two\" || true\n", []string{"a.sh:2"}},
		"three lines":                     {"a.sh", "cmd 'one\ntwo\n# three' || true\n", []string{"a.sh:3"}},
		"an escaped quote":                {"a.sh", "cmd \"one \\\"\n# two\" || true\n", []string{"a.sh:2"}},
		"a comment after the quote":       {"a.sh", "cmd 'one\n# two' # || true\n" + comment, nil},
		"a quote that opens again":        {"a.sh", "cmd 'one\ntwo' it's # || true\n", []string{"a.sh:2"}},
		"a comment with a quote":          {"a.sh", "cmd 'one\ntwo' # three' || true\n", nil},
		"a comment with a double quote":   {"a.sh", "cmd \"one\ntwo\" # three\" || true\n", nil},
		"a swallow before the comment":    {"a.sh", "cmd 'one\ntwo' || true # three'\n", []string{"a.sh:2"}},
		"a number sign in a new quote":    {"a.sh", "cmd 'one\ntwo' \"# three\" || true\n", []string{"a.sh:2"}},
		"a marker on the line":            {"a.sh", "cmd 'one\n# two' || true # guard:fail-open cmd may find nothing\n", nil},
		"an apostrophe in a comment":      {"a.sh", "# it's prose\n" + comment, nil},
		"an apostrophe after a command":   {"a.sh", "cmd # it's prose\n" + comment, nil},
		"a here-document":                 {"a.sh", "cat <<EOF\nit's prose\nEOF\n" + comment, nil},
		"a quoted here-document":          {"a.sh", "cat <<'EOF' >file\nit's prose\nEOF\n" + comment, nil},
		"a here-document with tabs":       {"a.sh", "cat <<-EOF\n\tit's prose\n\tEOF\n" + comment, nil},
		"two here-documents":              {"a.sh", "cmd <<A <<\"B\"\nit's\nA\nit's\nB\n" + comment, nil},
		"a here-document in a quote":      {"a.sh", "x=\"$(cat <<EOF\nsay \"it's\nEOF\n)\"\n" + comment, nil},
		"a swallow in a here-document":    {"a.sh", "cat <<EOF\nit's prose\ncmd || true\nEOF\n", []string{"a.sh:3"}},
		"a quote after a here-document":   {"a.sh", "cat <<EOF\nit's prose\nEOF\ncmd 'one\n# two' || true\n", []string{"a.sh:5"}},
		"a here-string":                   {"a.sh", "cat <<<word\ncmd 'one\n# two' || true\n", []string{"a.sh:3"}},
		"a shift":                         {"a.sh", "n=$((1 <<BITS))\ncmd 'one\n# two' || true\n", []string{"a.sh:3"}},
		"a quoted here-document operator": {"a.sh", "echo 'cat <<EOF'\ncmd 'one\n# two' || true\n", []string{"a.sh:3"}},

		"single quotes in a run block":     {"a.yml", workflow + "      - run: |\n          cmd 'one\n          # two' || true\n", []string{"a.yml:6"}},
		"double quotes in a run block":     {"a.yml", workflow + "      - run: >-  # why\n\n          cmd \"one\n          # two\" || true\n", []string{"a.yml:7"}},
		"a here-document in a run block":   {"a.yml", workflow + "      - run: |\n          cat <<EOF\n          it's prose\n          EOF\n          " + comment, nil},
		"a quote that ends with the block": {"a.yml", workflow + "      - name: x\n        about: |\n          it's prose\n        " + comment + "        run: |\n          " + comment, nil},
		"an apostrophe outside a block":    {"a.yml", "about: it's prose\n" + comment, nil},

		"a recipe":                        {"Makefile", "all:\n\t@cmd 'one \\\n\t# two' || true\n", []string{"Makefile:3"}},
		"a recipe without a second tab":   {"Makefile", "all:\n\t@cmd 'one \\\n# two' || true\n", []string{"Makefile:3"}},
		"a quote that ends with a recipe": {"Makefile", "all:\n\t$(info it's prose)\n\n" + comment + "other:\n\t" + comment, nil},
		"an apostrophe outside a recipe":  {"Makefile", "TEXT = it's prose\n" + comment, nil},
	} {
		t.Run(name, func(t *testing.T) {
			result, err := FailOpenShell().Scan(newTree(t, map[string]string{tc.file: tc.text}))
			if err != nil {
				t.Fatalf("Scan: %v", err)
			}
			if got := locations(result.Findings); !slices.Equal(got, tc.want) {
				t.Errorf("findings = %v, want %v in %q", got, tc.want, tc.text)
			}
		})
	}
}

// TestFailOpenReadsRecipePrefixes: Make takes "@", "-" and "+" away from the start of
// a recipe line, so the shell sees a comment behind them. On a line that continues
// another one they stay, and "@#" is a word.
func TestFailOpenReadsRecipePrefixes(t *testing.T) {
	for name, tc := range map[string]struct {
		file, text string
		want       []string
	}{
		"a silent comment":               {"Makefile", "all:\n\t@# why this has || true\n", nil},
		"two prefixes and a blank":       {"Makefile", "all:\n\t-@ # cmd || true\n", nil},
		"a blank behind the prefix":      {"Makefile", "all:\n\t@ # cmd || true\n", nil},
		"blanks around every prefix":     {"Makefile", "all:\n\t + -\t@ # cmd || true\n", nil},
		"a silent command":               {"Makefile", "all:\n\t@cmd || true\n", []string{"Makefile:2"}},
		"a quoted number sign":           {"Makefile", "all:\n\t@echo '#' || true\n", []string{"Makefile:2"}},
		"a prefix behind the command":    {"Makefile", "all:\n\tcmd @# || true\n", []string{"Makefile:2"}},
		"a continued line":               {"Makefile", "all:\n\t@cmd \\\n\t@# || true\n", []string{"Makefile:3"}},
		"a continued line without a tab": {"Makefile", "all:\n\t@cmd \\\n@# || true\n", []string{"Makefile:3"}},
		"a continued silent comment":     {"Makefile", "all:\n\t@# why \\\n\tcmd || true\n", []string{"Makefile:3"}},
		"behind an escaped backslash":    {"Makefile", "all:\n\t@echo \\\\\n\t@# cmd || true\n", nil},
		"behind three backslashes":       {"Makefile", "all:\n\t@echo \\\\\\\n\t@# || true\n", []string{"Makefile:3"}},
		"a continued quote":              {"Makefile", "all:\n\t@cmd 'one \\\n\t@# two' || true\n", []string{"Makefile:3"}},
		"no recipe":                      {"Makefile", "@# cmd || true\n", []string{"Makefile:1"}},
		"a script":                       {"a.sh", "\t@# cmd || true\n", []string{"a.sh:1"}},
		"a run block":                    {"a.yml", "      - run: |\n          @# cmd || true\n", []string{"a.yml:2"}},
	} {
		t.Run(name, func(t *testing.T) {
			result, err := FailOpenShell().Scan(newTree(t, map[string]string{tc.file: tc.text}))
			if err != nil {
				t.Fatalf("Scan: %v", err)
			}
			if got := locations(result.Findings); !slices.Equal(got, tc.want) {
				t.Errorf("findings = %v, want %v in %q", got, tc.want, tc.text)
			}
		})
	}
}

// TestFailOpenFollowsAContinuedWord: a "#" at the start of a line starts no comment
// when an escaped newline joins the line to a word.
func TestFailOpenFollowsAContinuedWord(t *testing.T) {
	const (
		script = "%s\n%s\n"
		block  = "      - run: |\n          %s\n          %s\n"
		recipe = "all:\n\t@%s\n\t%s\n"
		noTab  = "all:\n\t@%s\n%s\n"
	)
	for name, tc := range map[string]struct {
		first, second string
		reported      bool
	}{
		"a word":                        {`cmd arg\`, `#suffix || true`, true},
		"a word after a quote":          {`cmd "arg"\`, `#suffix || true`, true},
		"a word with an escaped blank":  {`cmd arg\ \`, `#suffix || true`, true},
		"a word with a swallow behind":  {`cmd arg\`, `#suffix # || true`, false},
		"a blank":                       {`cmd \`, `# why || true`, false},
		"an operator":                   {`cmd;\`, `# why || true`, false},
		"a blank on the next line":      {`cmd arg\`, ` # why || true`, false},
		"an escaped backslash":          {`cmd arg\\`, `# why || true`, false},
		"three backslashes":             {`cmd arg\\\`, `#suffix || true`, true},
		"no backslash":                  {`cmd arg`, `# why || true`, false},
		"a comment with a backslash":    {`cmd # why\`, `# why || true`, false},
		"a quote that goes on":          {`cmd "one\`, `# two" || true`, true},
		"a backslash in single quotes":  {`cmd 'a\'`, `# why || true`, false},
		"a swallow in the first line":   {`cmd || true;\`, `# why`, true},
		"a word that is only a newline": {`\`, `# why || true`, false},
	} {
		for kind, file := range map[string]struct{ name, text string }{
			"script": {"a.sh", script}, "run block": {"a.yml", block}, "recipe": {"Makefile", recipe}, "recipe without a tab": {"Makefile", noTab},
		} {
			t.Run(name+" in a "+kind, func(t *testing.T) {
				text := fmt.Sprintf(file.text, tc.first, tc.second)
				result, err := FailOpenShell().Scan(newTree(t, map[string]string{file.name: text}))
				if err != nil {
					t.Fatalf("Scan: %v", err)
				}
				if got := len(result.Findings) > 0; got != tc.reported {
					t.Errorf("reported = %v, want %v for %q", got, tc.reported, text)
				}
			})
		}
	}
}

// TestFailOpenEndsAContinuedWord: a word goes over one line end only, and over
// none that the shell does not see.
func TestFailOpenEndsAContinuedWord(t *testing.T) {
	for name, tc := range map[string]struct {
		file, text string
		want       []string
	}{
		"over two lines":                {"a.sh", "cmd arg\\\n\\\n#suffix || true\n", []string{"a.sh:3"}},
		"a blank line":                  {"a.sh", "cmd arg\\\n\n# why || true\n", nil},
		"two tabs in a recipe":          {"Makefile", "all:\n\t@cmd arg\\\n\t\t# why || true\n", nil},
		"a tab in a script":             {"a.sh", "cmd arg\\\n\t# why || true\n", nil},
		"a variable of a Makefile":      {"Makefile", "FILES = one\\\n# why || true\n", nil},
		"text of YAML outside a block":  {"a.yml", "about: one\\\n# why || true\n", nil},
		"the end of a block":            {"a.yml", "      - run: |\n          cmd arg\\\n# why || true\n", nil},
		"a line of a here-document":     {"a.sh", "cat <<EOF\none\\\nEOF\n# why || true\n", nil},
		"the start of a here-document":  {"a.sh", "cat <<EOF >file\\\none\nEOF\n# why || true\n", nil},
		"a second recipe after a first": {"Makefile", "all:\n\t@cmd arg\\\n\nother:\n\t# why || true\n", nil},
	} {
		t.Run(name, func(t *testing.T) {
			result, err := FailOpenShell().Scan(newTree(t, map[string]string{tc.file: tc.text}))
			if err != nil {
				t.Fatalf("Scan: %v", err)
			}
			if got := locations(result.Findings); !slices.Equal(got, tc.want) {
				t.Errorf("findings = %v, want %v in %q", got, tc.want, tc.text)
			}
		})
	}
}

// TestFailOpenReadsPastAClosingQuote: a line that closes a quote can have a comment
// behind it. Read by itself, the line has its quotes inside out.
func TestFailOpenReadsPastAClosingQuote(t *testing.T) {
	for name, tc := range map[string]struct {
		text string // with QUOTE for each quote
		want []string
	}{
		"a comment":                       {"echo QUOTEone\ndoneQUOTE # example: || true\n", nil},
		"a comment after a continuation":  {"echo QUOTEone \\\ndoneQUOTE # example: || true\n", nil},
		"a swallow":                       {"echo QUOTEone\ndoneQUOTE || true\n", []string{"a.sh:2"}},
		"a swallow behind a quoted sign":  {"echo QUOTEone\ndoneQUOTE QUOTE# textQUOTE || true\n", []string{"a.sh:2"}},
		"a swallow before the comment":    {"echo QUOTEone\ndoneQUOTE || true # why\n", []string{"a.sh:2"}},
		"a swallow in the quote":          {"echo QUOTEone\ncmd || trueQUOTE # why\n", []string{"a.sh:2"}},
		"a comment, then a real swallow":  {"echo QUOTEone\ndoneQUOTE # || true\ncmd || true\n", []string{"a.sh:3"}},
		"a line that ends in a new quote": {"echo QUOTEone\ndoneQUOTE QUOTE# || true\nQUOTE\n", []string{"a.sh:2"}},
	} {
		for kind, quote := range map[string]string{"double": `"`, "single": `'`} {
			t.Run(name+", "+kind, func(t *testing.T) {
				text := strings.ReplaceAll(tc.text, "QUOTE", quote)
				result, err := FailOpenShell().Scan(newTree(t, map[string]string{"a.sh": text}))
				if err != nil {
					t.Fatalf("Scan: %v", err)
				}
				if got := locations(result.Findings); !slices.Equal(got, tc.want) {
					t.Errorf("findings = %v, want %v in %q", got, tc.want, text)
				}
			})
		}
	}
}
