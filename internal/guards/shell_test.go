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
		if !swallowsExit(stripLineComment(line)) {
			t.Errorf("swallowsExit(%q) = false, want true", line)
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

// TestFailOpenFollowsAQuotedSubstitution: the quoting starts afresh inside "$( )", and
// its end returns to the quote around it.
func TestFailOpenFollowsAQuotedSubstitution(t *testing.T) {
	const comment = "# not cmd || true\n"
	for name, tc := range map[string]struct {
		text string
		want []int
	}{
		"a comment":                        {"x=\"$(\n" + comment + "cmd\n)\"\n" + comment, nil},
		"a comment behind a command":       {"x=\"$(cmd # || true\n)\"\n" + comment, nil},
		"a comment behind the start":       {"x=\"$(# || true\n)\"\n" + comment, nil},
		"a swallow":                        {"x=\"$(\ncmd || true\n)\"\n", []int{2}},
		"a swallow behind a comment":       {"x=\"$(\n# why\ncmd || true\n)\"\n", []int{3}},
		"a swallow behind the quote":       {"x=\"$(\ncmd\n)\" || true\n" + comment, []int{3}},
		"a number sign behind it":          {"x=\"$(\ncmd\n) # a\" || true\n" + comment, []int{3}},
		"a number sign in the outer quote": {"x=\"$(\ncmd\n)\n# a\" || true\n" + comment, []int{4}},
		"a parenthesis in single quotes":   {"x=\"$(\ncmd ')'\n" + comment + ")\"\n" + comment, nil},
		"a parenthesis in double quotes":   {"x=\"$(\ncmd \")\"\n" + comment + ")\"\n" + comment, nil},
		"an escaped parenthesis":           {"x=\"$(\ncmd \\)\n" + comment + ")\"\n" + comment, nil},
		"a number sign in a quote":         {"x=\"$(\ncmd \"\n# a\" || true\n)\"\n" + comment, []int{3}},
		"a quote that holds a swallow":     {"x=\"$(\ncmd ') # ' || true\n)\"\n" + comment, []int{2}},
		"a backslash in single quotes":     {"x=\"$(\ncmd '\\'\n" + comment + ")\"\n" + comment, nil},
		"a comment with an apostrophe":     {"x=\"$(\n# it's\n" + comment + ")\"\n" + comment, nil},
		"a comment with a double quote":    {"x=\"$(\n# a \"\n" + comment + ")\"\n" + comment, nil},
		"a comment with a parenthesis":     {"x=\"$(\n# a)\n" + comment + ")\"\n" + comment, nil},
		"a swallow behind such comments":   {"x=\"$(\n# it's a) \"\ncmd ' # a' || true\n)\"\n" + comment, []int{3}},
		"a subshell":                       {"x=\"$(\n(cmd)\n" + comment + ")\"\n" + comment, nil},
		"a comment in a subshell":          {"x=\"$(\n(\n# a)\ncmd)\n" + comment + ")\"\n" + comment, nil},
		"a process substitution":           {"x=\"$(\ncmd <(cmd)\n" + comment + ")\"\n" + comment, nil},
		"two levels":                       {"x=\"$(\ncmd \"$(\n" + comment + ")\"\n" + comment + ")\"\n" + comment, nil},
		"two levels, the inner one bare":   {"x=\"$(\ncmd $(\n" + comment + ")\n" + comment + ")\"\n" + comment, nil},
		"two levels with swallows":         {"x=\"$(\ncmd \"$(\ncmd || true\n)\n# a\" || true\n)\" || true\n" + comment, []int{3, 5, 6}},
		"two on one line":                  {"x=\"$(cmd) $(cmd # || true\n)\"\n" + comment, nil},
		"arithmetic":                       {"x=\"$(( (1 + 2) << 3 ))\n# a\" || true\n" + comment, []int{2}},
		"arithmetic in it":                 {"x=\"$(\ny=$(( (1 + 2) << BITS ))\n" + comment + ")\"\n" + comment, nil},
		"an arithmetic command in it":      {"x=\"$(\n((n++))\n" + comment + ")\"\n" + comment, nil},
		"an expansion with a parenthesis":  {"x=\"$(\ncmd ${a%)} ${a/ # /}\n" + comment + ")\"\n" + comment, nil},
		"an expansion with a number sign":  {"x=\"$(\ncmd ${a/ # /} || true\n)\"\n", []int{2}},
		"an expansion with quotes":         {"x=\"$(\ncmd \"${a:-\"b # c\"}\" || true\n" + comment + ")\"\n" + comment, []int{2}},
		"an escaped dollar sign":           {"x=\"\\$(\n# a\" || true\n" + comment, []int{2}},
		"a process number":                 {"x=\"$$(\n# a\" || true\n" + comment, []int{2}},
		"single quotes around it":          {"x='$(\n# a' || true\n" + comment, []int{2}},
		"a word behind a substitution":     {"x=\"$(\ncmd $(cmd)# || true\n)\"\n" + comment, []int{2}},
		"a word that goes on":              {"x=\"$(\ncmd arg\\\n#suffix || true\n)\"\n" + comment, []int{3}},
		"a blank before a continued line":  {"x=\"$(\ncmd \\\n" + comment + ")\"\n" + comment, nil},
		"a here-document":                  {"x=\"$(cat <<EOF\nit's a) \"\nEOF\n)\"\n" + comment, nil},
		"a here-document on another line":  {"x=\"$(\ncat <<EOF\nit's a) \"\nEOF\n" + comment + ")\"\n" + comment, nil},
		"a swallow in a here-document":     {"x=\"$(\ncat <<EOF\nit's\ncmd || true\nEOF\n)\"\n" + comment, []int{4}},
		"a here-string":                    {"x=\"$(\ncat <<<word\n" + comment + ")\"\n" + comment, nil},
		"a here-document in backquotes":    {"x=\"`cat <<EOF\nsay \"it's\nEOF\n`\"\n" + comment, nil},
		"a here-document behind the end":   {"x=\"$(cmd) <<EOF\"\ncmd 'one\n# two' || true\n", []int{3}},
	} {
		text, inBlock, inRecipe := tc.text, "      - run: |\n", "all:\n"
		for _, line := range strings.Split(strings.TrimSuffix(text, "\n"), "\n") {
			inBlock += "          " + line + "\n"
			inRecipe += "\t" + strings.ReplaceAll(line, "$", "$$") + "\n"
		}
		for kind, file := range map[string]struct {
			name, text string
			above      int // the lines before the script
		}{
			"script": {"a.sh", text, 0}, "run block": {"a.yml", inBlock, 1}, "recipe": {"Makefile", inRecipe, 1},
		} {
			t.Run(name+" in a "+kind, func(t *testing.T) {
				result, err := FailOpenShell().Scan(newTree(t, map[string]string{file.name: file.text}))
				if err != nil {
					t.Fatalf("Scan: %v", err)
				}
				var got []int
				for _, finding := range result.Findings {
					got = append(got, finding.Line-file.above)
				}
				if !slices.Equal(got, tc.want) {
					t.Errorf("reported lines = %v, want %v in %q", got, tc.want, file.text)
				}
			})
		}
	}
}

// TestFailOpenReportsWhatItCannotFollow: where the end of a quoted substitution is not
// known, a real swallow is reported, and so is a comment that mentions one.
func TestFailOpenReportsWhatItCannotFollow(t *testing.T) {
	for name, tc := range map[string]struct {
		file, text string
		want       []string
	}{
		"a case":                           {"a.sh", "x=\"$(\ncase $y in\na) echo \" # a\" || true ;;\nesac\n)\"\n", []string{"a.sh:3"}},
		"a case on one line":               {"a.sh", "x=\"$(case $y in a) echo \" # a\" || true ;; esac)\"\n", []string{"a.sh:1"}},
		"a comment behind a case":          {"a.sh", "x=\"$(\ncase $y in\na) cmd ;;\nesac\n)\"\n# not cmd || true\n", []string{"a.sh:6"}},
		"a comment before a case":          {"a.sh", "x=\"$(\n# not cmd || true\ncase $y in\na) cmd ;;\nesac\n)\"\n", nil},
		"a case outside a quote":           {"a.sh", "case $y in\na) x=\"$(cmd)\" ;;\nesac\n# not cmd || true\n", nil},
		"a word that starts with case":     {"a.sh", "x=\"$(\ncases a\n)\"\n# not cmd || true\n", nil},
		"backquotes":                       {"a.sh", "x=\"$(\ncmd `cmd # a` || true\n)\"\n", []string{"a.sh:2"}},
		"a quote escaped in $' '":          {"a.sh", "x=\"$(\ncmd $'\\'' ' # a' || true\n)\"\n", []string{"a.sh:2"}},
		"a here-document without a name":   {"a.sh", "x=\"$(\ncat <<$END\nit's\n$END\ncmd ' # a' || true\n)\"\n", []string{"a.sh:5"}},
		"a subshell that looks like (( ))": {"a.sh", "x=\"$((cmd # it's\n) | cmd ' # a' || true)\"\n", []string{"a.sh:2"}},
		"an apostrophe in an expansion":    {"a.sh", "x=\"$(\ncmd \"${a:-it's}\" ' # a' || true\n)\"\n", []string{"a.sh:2"}},
		"a word behind a parenthesis":      {"a.sh", "x=\"$(\ncmd !(a)#b || true\n)\"\n", []string{"a.sh:2"}},

		"the end of a block": {"a.yml", "      - run: |\n          x=\"$(case $y in a) ;; esac)\"\n      - run: |\n          # not cmd || true\n", nil},
		"the end of a rule":  {"Makefile", "all:\n\tx=\"$$(case $$y in a) ;; esac)\"\nother:\n\t# not cmd || true\n", nil},

		"a reference of Make":                {"Makefile", "all:\n\tx=\"$(info it's)\" # || true\n", nil},
		"a reference of Make in it":          {"Makefile", "all:\n\tx=\"$$(cmd $(info it's a) # || true\n\t)\"\n\t# not cmd || true\n", nil},
		"a swallow in a reference of Make":   {"Makefile", "all:\n\tx=\"$$(cmd $(shell cmd || true))\"\n", []string{"Makefile:2"}},
		"a quoted scalar of YAML":            {"a.yml", "run: \"x=$(cmd # a\\n) || true\"\n", []string{"a.yml:1"}},
		"a comment in a define":              {"Makefile", "define run\nx=\"$$(\n# not cmd || true\n)\"\nendef\n", nil},
		"a swallow in a define with a quote": {"Makefile", "define run\nx=\"$$(\ncmd ' # a' || true\n)\"\nendef\n", []string{"Makefile:3"}},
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
		"no recipe":                      {"Makefile", "@# cmd || true\n", nil}, // a comment of Make itself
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

// TestFailOpenReadsMakeComments: outside a recipe a "#" starts a comment wherever it
// stands, unless it is escaped or in a reference. Text that a shell gets, and the body
// of a define, are read by the rules of the shell.
func TestFailOpenReadsMakeComments(t *testing.T) {
	for name, tc := range map[string]struct {
		text string
		want []int
	}{
		"in a word":                       {"MODE := safe# historical fallback was || true\n", nil},
		"behind a blank":                  {"MODE := safe # historical fallback was || true\n", nil},
		"between quotes":                  {"MODE := 'safe # historical' || true\n", nil},
		"between double quotes":           {"MODE := \"safe # historical\" || true\n", nil},
		"escaped":                         {"MODE := safe\\# cmd || true\n", []int{1}},
		"behind two backslashes":          {"MODE := safe\\\\# cmd || true\n", nil},
		"behind three backslashes":        {"MODE := safe\\\\\\# cmd || true\n", []int{1}},
		"escaped, then a comment":         {"MODE := safe\\# cmd # || true\n", nil},
		"a swallow before it":             {"MODE := cmd || true# why\n", []int{1}},
		"a swallow without a comment":     {"MODE := cmd || true\n", []int{1}},
		"continued":                       {"MODE := safe # historical \\\n  fallback was || true\n", nil},
		"continued on a line with a tab":  {"# historical \\\n\tfallback was || true\n", nil},
		"continued over three lines":      {"# historical \\\n  fallback \\\n  was || true\nX = cmd || true\n", []int{4}},
		"not continued":                   {"# historical \\\\\nX = cmd || true\n", []int{2}},
		"on a continued line":             {"X = a \\\n\tb# || true\n", nil},
		"a swallow on a continued line":   {"X = a \\\n\tcmd '\\#' || true\n", []int{2}},
		"behind a semicolon in a value":   {"X = a; b# || true\n", nil},
		"behind other assignments":        {"X != cmd '\n#' || true\nexport X ?= a;b# || true\n$(A)_$(B) += a;b# || true\n", nil},
		"behind a directive":              {"ifeq (;,;)# || true\nendif ;# || true\nexport X;# || true\n", nil},
		"behind a prerequisite":           {"all: dep# || true\n", nil},
		"behind a prerequisite, a recipe": {"all: dep# ; || true\n", nil},

		"an inline recipe":                      {"all: ; cmd '#' || true\n", []int{1}},
		"an inline recipe with a word":          {"all:; cmd a#b || true\n", []int{1}},
		"an inline recipe with a comment":       {"all: ; cmd # || true\n", nil},
		"an inline recipe, silent":              {"all: ; @# cmd || true\n", nil},
		"an inline recipe that goes on":         {"all: ; cmd 'one \\\n# two' || true\n", []int{2}},
		"an inline recipe on a second line":     {"all: a \\\n  b ; cmd '#' || true\n", []int{2}},
		"an inline recipe, no quote before it":  {"other:\n\t$(info it's)\nall: ; cmd # || true\n", nil},
		"a recipe behind an inline one":         {"all: ; cmd\n\tcmd '#' || true\n", []int{2}},
		"a swallow before an inline recipe":     {"all: $(shell cmd || true) ; cmd\n", []int{1}},
		"a value of a target with a semicolon":  {"all: X = a; b# || true\n", []int{1}},
		"a target with the name of a directive": {"export: ; cmd '#' || true\ninclude : ; cmd '#' || true\n", []int{1, 2}},

		"a define":                         {"define run\ncmd '#' || true\nendef\n", []int{2}},
		"a define with a word":             {"define run\ncmd a#b || true\nendef\n", []int{2}},
		"a define with a comment":          {"define run\n# cmd || true\nendef\n", nil},
		"a define with a tab":              {"define run\n\t@cmd '#' || true\nendef\n", []int{2}},
		"a define with a continued quote":  {"define run\ncmd 'one \\\n# two' || true\nendef\n", []int{3}},
		"a define with an open quote":      {"define run\ncmd 'one\n# two' || true\nendef\n", []int{3}},
		"a define with prose":              {"define run\nit's\ncmd ' # a' || true\nendef\n", []int{3}},
		"a define with a modifier":         {"override export define run =\ncmd '#' || true\nendef\n", []int{2}},
		"a define in a define":             {"define run\n  define in\n  endef\ncmd '#' || true\nendef\nX = a# || true\n", []int{4}},
		"a define with a tab before endef": {"define run\n\tendef\ncmd '#' || true\nendef\n", []int{3}},
		"behind a define":                  {"define run\nit's\n  endef # || true\nX = a# || true\n", nil},
		"behind the name of a define":      {"define run# || true\nendef\n", nil},
		"a variable with the name define":  {"define = a\nX = a# || true\n", nil},

		"a call of the shell":              {"X := $(shell cmd '#' || true)\n", []int{1}},
		"a call in braces":                 {"X := ${shell cmd '#' || true}\n", []int{1}},
		"a call with parentheses":          {"X := $(shell (cmd) '#' || true)\n", []int{1}},
		"a call in a call":                 {"X := $(strip $(shell cmd) '#' || true)\n", []int{1}},
		"a call over two lines":            {"X := $(shell cmd \\\n  '#' || true)\n", []int{2}},
		"behind a call":                    {"X := $(shell cmd '#')# || true\n", nil},
		"behind a dollar sign":             {"X := a$# cmd || true\n", []int{1}},
		"behind two dollar signs":          {"X := a$$# cmd || true\n", nil},
		"a call as a rule":                 {"$(eval all: ; cmd '#' || true)\n", []int{1}},
		"a call that may start a recipe":   {"$(RULE) ; cmd '#' || true\n", []int{1}},
		"an assignment inside a reference": {"$(A:b=c): ; cmd '#' || true\n", []int{1}},
	} {
		t.Run(name, func(t *testing.T) {
			result, err := FailOpenShell().Scan(newTree(t, map[string]string{"Makefile": tc.text}))
			if err != nil {
				t.Fatalf("Scan: %v", err)
			}
			var got []int
			for _, finding := range result.Findings {
				got = append(got, finding.Line)
			}
			if !slices.Equal(got, tc.want) {
				t.Errorf("reported lines = %v, want %v in %q", got, tc.want, tc.text)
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

// TestFailOpenEndsAHereDocumentByItsOperator: only "<<-" lets tabs stand before the
// word that ends the document. In a recipe the shell never gets those tabs.
func TestFailOpenEndsAHereDocumentByItsOperator(t *testing.T) {
	const (
		comment = "# not cmd || true\n"
		// Read with a quote open, the second line looks like a comment.
		behind = "cmd 'one\n# two' || true\n" + comment
	)
	inBlock := func(script string) string {
		text := "      - run: |\n"
		for _, line := range strings.Split(strings.TrimSuffix(script, "\n"), "\n") {
			text += "          " + line + "\n"
		}
		return text
	}
	for name, tc := range map[string]struct {
		script string
		want   []int
	}{
		"plain, behind the true end":        {"cat <<EOF\n\tEOF\nit's prose\nEOF\n" + behind, []int{6}},
		"plain, in the body":                {"cat <<EOF\n\tEOF\nit's prose\ncmd 'a # b' || true\nEOF\n" + comment, []int{4}},
		"plain, two tabs":                   {"cat <<EOF\n\t\tEOF\nit's prose\nEOF\n" + behind, []int{6}},
		"plain, a quoted word":              {"cat <<'EOF'\n\tEOF\nit's prose\nEOF\n" + behind, []int{6}},
		"plain, a double-quoted word":       {"cat <<\"EOF\"\n\tEOF\nit's prose\nEOF\n" + behind, []int{6}},
		"plain, an escaped word":            {"cat <<\\EOF\n\tEOF\nit's prose\nEOF\n" + behind, []int{6}},
		"plain, a blank before the word":    {"cat << EOF\n\tEOF\nit's prose\nEOF\n" + behind, []int{6}},
		"plain, in a quoted substitution":   {"x=\"$(cat <<EOF\n\tEOF\nit's a) \"\nEOF\n)\"\n" + behind, []int{7}},
		"with tabs, behind the end":         {"cat <<-EOF\nit's prose\n\tEOF\n" + behind, []int{5}},
		"with tabs, an end without a tab":   {"cat <<-EOF\nit's prose\nEOF\n" + behind, []int{5}},
		"with tabs, in the body":            {"cat <<-EOF\n\tit's prose\n\tcmd 'a # b' || true\n\tEOF\n" + comment, []int{3}},
		"with tabs, a blank is no tab":      {"cat <<-EOF\n EOF\nit's prose\n\tEOF\n" + behind, []int{6}},
		"with tabs, a blank after the dash": {"cat <<- 'EOF'\nit's prose\n\t\tEOF\n" + behind, []int{5}},
		"a plain one, then one with tabs":   {"cmd <<A <<-B\n\tA\nit's prose\nA\nit's prose\n\tB\n" + behind, []int{8}},
		"one with tabs, then a plain one":   {"cmd <<-A <<B\nit's prose\n\tA\n\tB\nit's prose\nB\n" + behind, []int{8}},
		"the same word with both operators": {"cmd <<A <<-A\n\tA\nit's prose\nA\n\tA\n" + behind, []int{7}},
	} {
		for kind, file := range map[string]struct {
			name, text string
			above      int // the lines before the script
		}{
			"script": {"a.sh", tc.script, 0}, "run block": {"a.yml", inBlock(tc.script), 1},
		} {
			t.Run(name+" in a "+kind, func(t *testing.T) {
				requireReportedLines(t, file.name, file.text, file.above, tc.want)
			})
		}
	}

	for name, tc := range map[string]struct {
		text string
		want []int
	}{
		"plain in a recipe":         {"all:\n\tcat <<EOF\n\tit's prose\n\t\tEOF\n\tcmd 'one\n\t# two' || true\n\t" + comment, []int{6}},
		"with tabs in a recipe":     {"all:\n\tcat <<-EOF\n\tit's prose\n\t\tEOF\n\tcmd 'one\n\t# two' || true\n\t" + comment, []int{6}},
		"two in a recipe":           {"all:\n\tcmd <<A <<-B\n\tit's\n\t\tA\n\tit's\n\t\tB\n\tcmd 'one\n\t# two' || true\n", []int{8}},
		"with tabs in a define":     {"define run\ncat <<-EOF\nit's prose\n\tEOF\ncmd 'one\n# two' || true\nendef\n", []int{6}},
		"plain in a define, no tab": {"define run\ncat <<EOF\nit's prose\nEOF\ncmd 'one\n# two' || true\nendef\n", []int{6}},
		"plain on a continued line": {"all:\n\tcat <<EOF; \\\n\t\tEOF\n\tit's prose\n\tEOF\n\tcmd 'one\n\t# two' || true\n", []int{7}},
	} {
		t.Run(name, func(t *testing.T) { requireReportedLines(t, "Makefile", tc.text, 0, tc.want) })
	}
}

// TestFailOpenReadsASubstitutionBehindANumberSignOfADocument has what a shell does with
// each case: in the body of a here-document a "#" starts no comment, so a substitution
// behind it runs, unless the word that ends the document is quoted.
func TestFailOpenReadsASubstitutionBehindANumberSignOfADocument(t *testing.T) {
	for name, tc := range map[string]struct {
		text string
		want []int
	}{
		"a substitution":                    {"cat <<EOF\n# made by $(cmd || true)\nEOF", []int{2}},
		"backquotes":                        {"cat <<EOF\n# made by `cmd || true`\nEOF", []int{2}},
		"with tabs":                         {"cat <<-EOF\n# made by $(cmd || true)\nEOF", []int{2}},
		"a second document":                 {"cat <<'A' <<B\n# $(cmd || true)\nA\n# $(cmd || true)\nB", []int{4}},
		"a second substitution":             {"cat <<EOF\n# $(cmd) `cmd` $(cmd || true)\nEOF", []int{2}},
		"an expansion around it":            {"cat <<EOF\n# ${name:-$(cmd || true)}\nEOF", []int{2}},
		"arithmetic around it":              {"cat <<EOF\n# $((1 + $(cmd || true)))\nEOF", []int{2}},
		"behind arithmetic":                 {"cat <<EOF\n# $((1 + (2))) $(cmd || true)\nEOF", []int{2}},
		"quotes are text":                   {"cat <<EOF\n# it's '$(cmd || true)'\nEOF", []int{2}},
		"an escaped backslash":              {"cat <<EOF\n# \\\\$(cmd || true)\nEOF", []int{2}},
		"an escaped one in backquotes":      {"cat <<EOF\n# `cmd \\`cmd || true\\``\nEOF", []int{2}},
		"a number sign in a quote in it":    {"cat <<EOF\n# $(cmd '# )' || true)\nEOF", []int{2}},
		"a number sign in an expansion":     {"cat <<EOF\n$(cmd ${a%% # *} || true)\nEOF", []int{2}},
		"what cannot be followed":           {"cat <<EOF\n# $(case a in a) cmd || true ;; esac)\nEOF", []int{2}},
		"over lines":                        {"cat <<EOF\n# $(\ncmd '# a' || true\n)\nEOF", []int{3}},
		"over lines, a quote in it":         {"cat <<EOF\n# $(cmd '\n# a' || true)\nEOF", []int{3}},
		"over lines, another one behind it": {"cat <<EOF\n# $(\ncmd # not cmd || true\n) # $(cmd || true)\nEOF", []int{4}},
		"backquotes over lines":             {"cat <<EOF\n# `cmd '\n# a' || true`\nEOF", []int{3}},

		"no substitution":                  {"cat <<EOF\n# why || true\nEOF", nil},
		"behind a substitution":            {"cat <<EOF\n# $(cmd) why || true\nEOF", nil},
		"behind backquotes":                {"cat <<EOF\n# `cmd` why || true\nEOF", nil},
		"in front of a substitution":       {"cat <<EOF\n# why || true $(cmd)\nEOF", nil},
		"a quoted end":                     {"cat <<'EOF'\n# $(cmd || true) `cmd || true`\nEOF", nil},
		"a double-quoted end":              {"cat <<\"EOF\"\n# $(cmd || true)\nEOF", nil},
		"an escaped end":                   {"cat <<\\EOF\n# $(cmd || true)\nEOF", nil},
		"an escaped substitution":          {"cat <<EOF\n# \\$(cmd || true)\nEOF", nil},
		"escaped backquotes":               {"cat <<EOF\n# \\`cmd || true\\`\nEOF", nil},
		"a process number":                 {"cat <<EOF\n# $$(cmd || true)\nEOF", nil},
		"a process substitution":           {"cat <<EOF\n# <(cmd || true)\nEOF", nil},
		"a comment in it":                  {"cat <<EOF\n# $(cmd # || true\n)\nEOF", nil},
		"a comment in it hides another":    {"cat <<EOF\n# $(cmd # $(cmd || true)\n)\nEOF", nil},
		"a comment in backquotes":          {"cat <<EOF\n# `cmd # || true`\nEOF", nil},
		"over lines, a comment in it":      {"cat <<EOF\n# $(\n# not cmd || true\n)\nEOF", nil},
		"over lines, text behind it":       {"cat <<EOF\n# $(\ncmd\n) # why || true\n# why || true\nEOF", nil},
		"backquotes over lines, then text": {"cat <<EOF\n# `cmd\n# a` why || true\n# why || true\nEOF", nil},
		"a comment behind the document":    {"cat <<EOF\n# $(cmd\nEOF\n# not cmd || true", nil},
	} {
		inBlock, inRecipe := "      - run: |\n", "all:\n"
		for _, line := range strings.Split(tc.text, "\n") {
			inBlock += "          " + line + "\n"
			inRecipe += "\t" + strings.ReplaceAll(line, "$", "$$") + "\n"
		}
		t.Run(name+" in a script", func(t *testing.T) { requireReportedLines(t, "a.sh", tc.text+"\n", 0, tc.want) })
		t.Run(name+" in a run block", func(t *testing.T) { requireReportedLines(t, "a.yml", inBlock, 1, tc.want) })
		t.Run(name+" in a recipe", func(t *testing.T) { requireReportedLines(t, "Makefile", inRecipe, 1, tc.want) })
	}
	for name, tc := range map[string]struct {
		file, text string
		want       []int
	}{
		"a reference of Make":                {"Makefile", "all:\n\tcat <<EOF\n\t# $(call name, || true)\n\tEOF\n", nil},
		"an escaped reference of Make":       {"Makefile", "all:\n\tcat <<EOF\n\t# \\$(call name, || true)\n\tEOF\n", nil},
		"a substitution behind a reference":  {"Makefile", "all:\n\tcat <<EOF\n\t# $(name) $$(cmd || true)\n\tEOF\n", []int{3}},
		"a substitution in a define":         {"Makefile", "define run\ncat <<EOF\n# $$(cmd || true)\nEOF\nendef\n", []int{3}},
		"a substitution in a quoted scalar":  {"a.yml", `- run: "cat <<EOF\n# $(cmd || true)\nEOF"` + "\n", []int{1}},
		"text behind one in a quoted scalar": {"a.yml", `- run: "cat <<EOF\n# $(cmd) why || true\nEOF"` + "\n", nil},
	} {
		t.Run(name, func(t *testing.T) { requireReportedLines(t, tc.file, tc.text, 0, tc.want) })
	}
}

// requireReportedLines scans a tree with one file and compares the lines that are
// reported, counted from the line behind the first above ones.
// TestFailOpenCarriesAWordOnBehindASubstitution has what a shell does with each case: a
// "#" behind the end of a substitution is part of the word, and behind a subshell it
// starts a comment.
func TestFailOpenCarriesAWordOnBehindASubstitution(t *testing.T) {
	for name, tc := range map[string]struct {
		text string
		want []int
	}{
		"a substitution":                    {"check $(name)#suffix || true", []int{1}},
		"a blank behind it":                 {"check $(name) #suffix || true", nil},
		"a semicolon behind it":             {"check $(name);#suffix || true", nil},
		"in a word":                         {"check a$(name)b#suffix || true", []int{1}},
		"an assignment":                     {"x=$(name)#suffix || true", []int{1}},
		"two levels":                        {"check $(name $(name))#suffix || true", []int{1}},
		"a subshell in it":                  {"check $( (name) )#suffix || true", []int{1}},
		"a parenthesis in a quote":          {"check $(name \")\")#suffix || true", []int{1}},
		"an opening one in a quote":         {"check $(name '(')#suffix || true", []int{1}},
		"an escaped parenthesis":            {"check $(name \\()#suffix || true", []int{1}},
		"over lines":                        {"check $(\nname\n)#suffix || true", []int{3}},
		"over lines, a comment in it":       {"check $(\nname # it's ) || true\n)#suffix || true", []int{3}},
		"over lines, two levels":            {"check $(\nname $(\nname\n)#a || true\n)#suffix || true", []int{4, 5}},
		"over lines, a comment behind it":   {"check $(\nname\n) # not cmd || true", nil},
		"a joined line behind it":           {"check $(name)\\\n#suffix || true", []int{2}},
		"a joined line behind a blank":      {"check $(name) \\\n#suffix || true", nil},
		"arithmetic":                        {"check $((1+(2)))#suffix || true", []int{1}},
		"a process substitution":            {"check <(name)#suffix || true", []int{1}},
		"a process substitution for output": {"check >(name (a))#suffix || true", []int{1}},
		"a subshell":                        {"(a) # text || true", nil},
		"a subshell, no blank":              {"a; (b)#c || true", nil},
		"a subshell around one":             {"(check $(name))#c || true", nil},
		"a subshell around one, in it":      {"(check $(name)#c || true)", []int{1}},
		"a subshell behind one":             {"check $(name); (b)#c || true", nil},
		"a single quote around it":          {"check '$(' name; (b)#c || true", nil},
		"what cannot be followed":           {"check $(name `it's`)#suffix || true", []int{1}},
	} {
		inBlock, inRecipe := "      - run: |\n", "all:\n"
		for _, line := range strings.Split(tc.text, "\n") {
			inBlock += "          " + line + "\n"
			inRecipe += "\t" + strings.ReplaceAll(line, "$", "$$") + "\n"
		}
		t.Run(name+" in a script", func(t *testing.T) { requireReportedLines(t, "a.sh", tc.text+"\n", 0, tc.want) })
		t.Run(name+" in a run block", func(t *testing.T) { requireReportedLines(t, "a.yml", inBlock, 1, tc.want) })
		t.Run(name+" in a recipe", func(t *testing.T) { requireReportedLines(t, "Makefile", inRecipe, 1, tc.want) })
		if !strings.Contains(tc.text, "\n") {
			t.Run(name+" in a line of YAML", func(t *testing.T) { requireReportedLines(t, "a.yml", "- run: "+tc.text+"\n", 0, tc.want) })
			t.Run(name+" in a here-document", func(t *testing.T) {
				requireReportedLines(t, "a.sh", "sh <<'EOF'\n"+tc.text+"\nEOF\n", 1, tc.want)
			})
		}
	}
	for name, tc := range map[string]struct {
		text string
		want []int
	}{
		"a reference of Make":                {"all:\n\tcheck $(name)#suffix || true\n", []int{2}},
		"a blank behind a reference of Make": {"all:\n\tcheck $(name) #suffix || true\n", nil},
		"a reference of Make in the other":   {"all:\n\tcheck $$(name $(call a,it's))#suffix || true\n", []int{2}},
		"an escaped reference of Make":       {"all:\n\tcheck \\$(name)#suffix || true\n", []int{2}},
		"a reference of Make over lines":     {"all:\n\tcheck $(call name,\\\n\t$(a \\\n\tit's))#suffix || true\n", []int{4}},
		"a comment behind such a reference":  {"all:\n\tcheck $(call name,\\\n\tit's) #suffix || true\n", nil},
		"a subshell in a recipe":             {"all:\n\t(check $(name))#suffix || true\n", nil},
		"a recipe on the line of its rule":   {"all: ; check $$(name)#suffix || true\n", []int{1}},
		"a comment of Make":                  {"A = $(name)#suffix || true\n", nil},
	} {
		t.Run(name, func(t *testing.T) { requireReportedLines(t, "Makefile", tc.text, 0, tc.want) })
	}
}

func requireReportedLines(t *testing.T, name, text string, above int, want []int) {
	t.Helper()
	result, err := FailOpenShell().Scan(newTree(t, map[string]string{name: text}))
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	var got []int
	for _, finding := range result.Findings {
		got = append(got, finding.Line-above)
	}
	if !slices.Equal(got, want) {
		t.Errorf("reported lines = %v, want %v in %q", got, want, text)
	}
}

// TestFailOpenReadsAQuotedScalar gives the same script in each style of quotes that YAML
// has.
func TestFailOpenReadsAQuotedScalar(t *testing.T) {
	inDouble := strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`)
	for name, tc := range map[string]struct {
		script string
		want   []int
	}{
		"a swallow":                          {`check || true`, []int{1}},
		"a swallow behind a quote":           {`check "a # b" || true`, []int{1}},
		"a swallow behind a single quote":    {`check 'a # b' || true`, []int{1}},
		"a swallow behind a word":            {`check a#b || true`, []int{1}},
		"a swallow behind a count":           {`check $# || true`, []int{1}},
		"a swallow behind an escape":         {`check \# || true`, []int{1}},
		"a swallow behind a substitution":    {`check $(name)#b || true`, []int{1}},
		"a swallow behind a list":            {`a=(b)#c || true`, []int{1}},
		"a swallow behind a $' '":            {`check $'a\'b' 'c # d' || true`, []int{1}},
		"a swallow behind backquotes":        {"check \"`name \"a # b\"`\" || true", []int{1}},
		"a swallow in front of a comment":    {`check || true # why`, []int{1}},
		"a comment that mentions one":        {`check # not || true`, nil},
		"no swallow":                         {`check "it's"`, nil},
		"a swallow with a reason in a quote": {`check || true # guard:fail-open it is a probe`, nil},
	} {
		for style, scalar := range map[string]string{
			"single quotes": "'" + strings.ReplaceAll(tc.script, "'", "''") + "'",
			"double quotes": `"` + inDouble.Replace(tc.script) + `"`,
		} {
			for place, line := range map[string]string{
				"with a key":               "run: " + scalar,
				"as a list item":           "  - run: " + scalar,
				"with a comment behind it": "  - run: " + scalar + " # it's not || true",
			} {
				t.Run(name+" in "+style+" "+place, func(t *testing.T) { requireReportedLines(t, "a.yml", line+"\n", 0, tc.want) })
			}
		}
	}
	for name, tc := range map[string]struct {
		text string
		want []int
	}{
		"a swallow behind a comment and a line end": {`run: "true # why\ncheck || true"`, []int{1}},
		"a comment behind a line end":               {`run: "check\n# not || true"`, nil},
		"an escape that is not known":               {`run: "check \x41 # b || true"`, []int{1}},
		"a quote that does not end":                 {`run: "check # b || true`, []int{1}},
		"text behind the quote":                     {`run: "check" || true`, []int{1}},
		"a script on the next lines":                {"run: \"check\"\nnext: |\n  a 'b\n  # c' || true", []int{4}},
	} {
		t.Run(name, func(t *testing.T) { requireReportedLines(t, "a.yml", tc.text+"\n", 0, tc.want) })
	}
}
