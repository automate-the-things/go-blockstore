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
	"bufio"
	"errors"
	"runtime"
	"slices"
	"strings"
	"testing"
)

// TestPrivilegedJudgesACommandApartFromItsComment: a comment does not excuse the command
// it stands behind, and a warning that is printed or stands in a comment is still one.
func TestPrivilegedJudgesACommandApartFromItsComment(t *testing.T) {
	const command = "docker run --privileged image # never use it"
	for _, tc := range []struct {
		name, file, text string
		want             []int
	}{
		{"script", "a.sh", command, []int{1}},
		{"script, not the fix", "a.sh", "docker run --privileged # is not the fix", []int{1}},
		{"script, a comment without a blank", "a.sh", "docker run --privileged image #never use it", []int{1}},
		{"script, a comment behind a semicolon", "a.sh", "docker run --privileged image;# never use it", []int{1}},
		{"script, a warning above", "a.sh", "# Never use --privileged.\ndocker run --privileged image", []int{2}},
		{"script, a warning above and behind", "a.sh", "# never use it\n" + command, []int{2}},
		{"script, the second line of a command", "a.sh", "docker run \\\n  --privileged image # never use it", []int{2}},
		{"script, a quoted mark in front", "a.sh", "docker run -e 'A= #b' --privileged image # never use it", []int{1}},
		{"script, a mark in a word", "a.sh", "docker run --privileged image#1 # never use it", []int{1}},
		{"script in a quote of several lines", "a.sh", "bash -c '\n" + command + "\n'", []int{2}},
		{"script behind an open quote", "a.sh", "echo \"a\nb\"; " + command, []int{2}},
		{"script in a here-document", "a.sh", "cat <<EOF\ndon't stop\n" + command + "\nEOF", []int{3}},
		{"script, what is open is not known", "a.sh", "x=\"$(case a in a) echo;; esac)\"\n" + command, []int{2}},
		{"script, not known on the line itself", "a.sh", "x=\"$(case a in a) docker run --privileged i;; esac)\" # never use it", []int{1}},

		{"block of YAML", "a.yml", "- run: |\n    set -e\n    " + command, []int{3}},
		{"line of YAML", "a.yaml", "- run: " + command, []int{1}},
		{"recipe", "Makefile", "x:\n\t@" + command, []int{2}},
		{"recipe on the line of its rule", "Makefile", "x: ; " + command, []int{1}},
		{"variable of Make", "Makefile", "RUN = " + command, []int{1}},
		{"call of the shell in Make", "Makefile", "OUT := $(shell " + command + ")", []int{1}},
		{"define", "Makefile", "define X\necho \"a\n" + command + "\nendef", []int{3}},

		{"fence in a page", "a.md", "```sh\n" + command + "\n```", []int{2}},
		{"fence in a page, a warning above", "a.md", "Never use this:\n\n```\n# never use it\ndocker run --privileged image\n```", []int{5}},
		{"fence in a page, other marks", "a.md", "~~~\n```\n" + command + "\n~~~", []int{3}},
		{"fence in an item", "a.md", "- ```\n  " + command + "\n  ```\n\nDo not\nuse --privileged", []int{2}},
		{"fence in a quote", "a.md", "> ```\n> " + command + "\n> ```", []int{2}},

		{"offer in a comment behind a command", "a.sh", "docker run image # try --privileged", []int{1}},
		{"offer in a comment of a recipe", "Makefile", "x:\n\tdocker run image # try --privileged", []int{2}},
		{"offer in a comment of Make", "Makefile", "A = b # try --privileged", []int{1}},

		{"warning in a comment behind a command", "a.sh", "docker run image # never use --privileged", nil},
		{"warning in a comment of YAML", "a.yml", "- run: |\n    docker run image # never use --privileged", nil},
		{"warning in a comment of a recipe", "Makefile", "x:\n\tdocker run image # never use --privileged", nil},
		{"warning in a comment of Make", "Makefile", "A = b # never use --privileged", nil},
		{"warning in a wrapped comment", "a.sh", "docker run image\n# Do not use\n# --privileged here", nil},
		{"printed warning", "a.sh", "echo \"Never use --privileged\"", nil},
		{"printed warning with a comment", "a.sh", "echo \"Never use --privileged\" # the reason is above", nil},
		{"printed warning with a mark in its quote", "a.sh", "echo \"See #12: --privileged is not the fix\"", nil},
		{"printed warning with the mark behind the flag", "a.sh", "echo \"--privileged is not the fix (see #12)\"", nil},
		{"printed warning in YAML", "a.yml", "- run: |\n    echo \"Do not use --privileged\"", nil},
		{"printed warning in a recipe", "Makefile", "x:\n\t@echo \"Do not use --privileged\"", nil},
		{"printed warning in a here-document", "a.sh", "cat <<EOF\nDo not use --privileged\nEOF", nil},
		{"printed warning in a fence", "a.md", "```\necho \"Do not use --privileged\"\n```", nil},
		{"warning in a comment of a fence", "a.md", "```\n# Do not use\n# --privileged here\ndocker run image\n```", nil},
		{"prose behind a fence", "a.md", "```\ndocker run image\n```\nDo not\nuse --privileged", nil},
		{"prose with a mark", "a.md", "The flag --privileged # do not use it", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			result, err := PrivilegedAsRemedy().Scan(newTree(t, map[string]string{tc.file: tc.text + "\n"}))
			if err != nil {
				t.Fatalf("Scan: %v", err)
			}
			var got []int
			for _, finding := range result.Findings {
				got = append(got, finding.Line)
			}
			if !slices.Equal(got, tc.want) {
				t.Errorf("reported lines %v, want %v for %q", got, tc.want, tc.text)
			}
		})
	}
}

// TestPrivilegedJudgesAFlagByItsPlace has the flag as an argument of a program, which no
// warning excuses, and the flag in text that is only printed, which is judged as prose.
func TestPrivilegedJudgesAFlagByItsPlace(t *testing.T) {
	for _, tc := range []struct {
		name, text string
		want       []int
	}{
		{"a warning in the next command", `docker run --privileged image && echo "never use it"`, []int{1}},
		{"a warning in the arguments", `docker run --privileged image sh -c 'echo never use it'`, []int{1}},
		{"a warning in front", `echo "never use it" && docker run --privileged image`, []int{1}},
		{"behind a semicolon", `echo "never use it"; docker run --privileged image; echo "never use it"`, []int{1}},
		{"behind a pipe", `echo "never use it" | docker run --privileged image`, []int{1}},
		{"in front of a pipe", `docker run --privileged image | echo "never use it"`, []int{1}},
		{"with a value", `docker run --privileged=true image && echo "never use it"`, []int{1}},
		{"in quotes", `docker run "--privileged" image && echo "never use it"`, []int{1}},
		{"in a script of its own", `sh -c 'docker run --privileged image; echo "never use it"'`, []int{1}},
		{"in a script of its own over lines", "sh -c '\ndocker run --privileged image; echo \"never use it\"\n'", []int{2}},
		{"on the next line of a command", "docker run \\\n  --privileged image && echo \"never use it\"", []int{2}},
		{"behind a condition", `if true; then docker run --privileged image; else echo "never use it"; fi`, []int{1}},
		{"in a subshell", `(docker run --privileged image; echo "never use it")`, []int{1}},
		{"in a substitution that is printed", `echo "$(docker run --privileged image) never use it"`, []int{1}},
		{"in backquotes that are printed", "echo \"`docker run --privileged image` never use it\"", []int{1}},
		{"in a variable", `ARGS=--privileged # never use it`, []int{1}},
		{"in a variable for a print", `ARGS=--privileged echo "never use it"`, []int{1}},
		{"in a list", `ARGS=(echo "never use --privileged")`, []int{1}},
		{"in a word of a loop", `for x in echo never use --privileged; do run "$x"; done`, []int{1}},
		{"behind a quote with a backslash", `echo $'it\'s'; docker run --privileged image 'never use it'`, []int{1}},
		{"behind an apostrophe in an expansion", `echo "${a:-it's}"; docker run --privileged image "never use it"`, []int{1}},
		{"in a document for a shell", "sh <<'EOF'\ndocker run --privileged image && echo \"never use it\"\nEOF", []int{2}},
		{"in a document that goes to a shell", "cat <<'EOF' | sh\ndocker run --privileged image && echo \"never use it\"\nEOF", []int{2}},
		{"in a document that goes to a file", "cat > run <<'EOF'\ndocker run --privileged image && echo \"never use it\"\nEOF", []int{2}},
		{"in a substitution of a document", "cat <<EOF\n$(docker run --privileged image) never use it\nEOF", []int{2}},
		{"behind a number sign of a document", "cat <<EOF\n# $(docker run --privileged image)\nEOF", []int{2}},
		{"behind a number sign and a warning of a document", "cat <<EOF\n# never use it: $(docker run --privileged image)\nEOF", []int{2}},
		{"behind text and a number sign of a document", "cat <<EOF\nname # never use $(docker run --privileged image)\nEOF", []int{2}},
		{"in backquotes behind a number sign of a document", "cat <<EOF\n# never use it: `docker run --privileged image`\nEOF", []int{2}},
		{"in a warning on a comment line of a document", "cat <<EOF\n# never use $(docker run --privileged image)\nEOF", []int{2}},
		{"in backquotes in a warning of a document", "cat <<EOF\n# never use `docker run --privileged image`\nEOF", []int{2}},
		{"in front of a warning of a document", "cat <<EOF\n# $(docker run --privileged image) never use it\nEOF", []int{2}},
		{"behind the flag in a warning of a document", "cat <<EOF\n# never use --privileged: $(docker run --privileged image)\nEOF", []int{2}},
		{"in a wrapped warning of a document", "cat <<EOF\n# never\n# use $(docker run --privileged image)\n# here\nEOF", []int{3}},
		{"on the first line of a substitution in a warning", "cat <<EOF\n# never use $(docker run --privileged image |\nsh)\nEOF", []int{2}},
		{"on the next line of a substitution in a warning", "cat <<EOF\n# never use $(docker run \\\n  --privileged image && echo \"never use it\")\nEOF", []int{3}},
		{"within the lines of a substitution in a warning", "cat <<EOF\n# never use $(\ndocker run --privileged image && echo \"never use it\"\n)\nEOF", []int{3}},
		{"within the lines of backquotes in a warning", "cat <<EOF\n# never use `\ndocker run --privileged image && echo \"never use it\"\n`\nEOF", []int{3}},
		{"in a case in a warning of a document", "cat <<EOF\n# never use $(case a in a) docker run --privileged image;; esac)\nEOF", []int{2}},
		{"in a warning behind a case of a document", "cat <<EOF\n$(case a in a) echo;; esac)\n# never use $(docker run --privileged image)\nEOF", []int{3}},

		{"printed for another program", `docker run $(echo "never use --privileged") image`, []int{1}},
		{"printed into a pipe", `echo "docker run --privileged image; echo never use it" | sh`, []int{1}},
		{"printed into a pipe over lines", "echo '\ndocker run --privileged image; echo never use it\n' | sh", []int{2}},
		{"printed into a pipe by a group", `{ echo "never use it: --privileged is not the fix"; } | sh`, []int{1}},
		{"printed into a pipe by a loop", `while true; do echo "--privileged is not the fix"; done | sh`, []int{1}},
		{"printed into a file", `echo "docker run --privileged image; echo never use it" > run`, []int{1}},
		{"printed into a file named first", `> run echo "--privileged is not the fix"`, []int{1}},
		{"printed by another program", `docker run image echo "never use --privileged"`, []int{1}},

		{"a printed offer", `echo "Use --privileged"`, []int{1}},
		{"a printed offer in front of a warning", `echo "Use --privileged"; echo "never use it"`, []int{1}},
		{"a printed offer behind a warning", `echo "never use it"; echo "--privileged"`, []int{1}},
		{"a printed offer over lines", "echo \"\nUse --privileged\n\"", []int{2}},

		{"a printed warning", `echo "never use --privileged"`, nil},
		{"a printed warning without quotes", `echo never use --privileged`, nil},
		{"a printed warning in a format", `printf '%s: do not use --privileged\n' "$0"`, nil},
		{"a printed warning behind a command", `docker run image && echo "never use --privileged"`, nil},
		{"a printed warning in front of a command", `echo "never use --privileged"; docker run image`, nil},
		{"a printed warning to the error output", `echo "never use --privileged" >&2; exit 1`, nil},
		{"a printed warning to a device", `echo "never use --privileged" > /dev/stderr`, nil},
		{"a printed warning over lines", "echo \"\nnever use --privileged\n\" >&2", nil},
		{"a printed warning on the next line", "echo \\\n  \"never use --privileged\"", nil},
		{"a printed warning behind a condition", `if true; then echo "never use --privileged"; fi`, nil},
		{"a printed warning in a function", "warn() {\necho \"never use --privileged\"\n}", nil},
		{"a printed warning in a case", "case $x in\na | b) echo \"never use --privileged\" ;;\nesac", nil},
		{"a printed warning in a subshell", `(echo "never use --privileged")`, nil},
		{"a printed warning with a variable", `X=1 echo "$(name) ${y:-z}: never use --privileged"`, nil},
		{"a printed warning in a document", "cat >&2 <<EOF\nnever use --privileged\nEOF", nil},
		{"a warning in a comment line of a document", "cat <<EOF\n# never use --privileged\nEOF", nil},
		{"a warning behind text and a number sign of a document", "cat <<EOF\nname # never use --privileged on $(hostname)\nEOF", nil},
		{"a warning in a comment line with a substitution", "cat <<EOF\n# never use --privileged on $(hostname)\nEOF", nil},
		{"a warning over comment lines of a document", "cat <<EOF\n# never use\n# --privileged on $(hostname)\n# or elsewhere\nEOF", nil},
		{"a warning in a comment line behind a case", "cat <<EOF\n$(case a in a) echo;; esac)\n# never use --privileged\nEOF", nil},
		{"a warning in a comment within a substitution", "cat <<EOF\n$(\n# never use --privileged\nhostname)\nEOF", nil},
		{"a warning with an escaped substitution", "cat <<EOF\n# never use \\$(docker run --privileged image)\nEOF", nil},
		{"a warning with a substitution in a quoted document", "cat <<'EOF'\n# never use $(docker run --privileged image)\nEOF", nil},
		{"a warning with a substitution behind a document", "cat <<EOF\ntext\nEOF\n# never use $(docker run --privileged image)", nil},
		{"a warning with a substitution in a comment", "# never use $(docker run --privileged image)", nil},
	} {
		inBlock, inRecipe := "- run: |\n", "all:\n"
		for _, line := range strings.Split(tc.text, "\n") {
			inBlock += "    " + line + "\n"
			inRecipe += "\t" + strings.ReplaceAll(line, "$", "$$") + "\n"
		}
		t.Run(tc.name+" in a script", func(t *testing.T) { requireOffers(t, "a.sh", tc.text+"\n", 0, tc.want) })
		t.Run(tc.name+" in a run block", func(t *testing.T) { requireOffers(t, "a.yml", inBlock, 1, tc.want) })
		t.Run(tc.name+" in a recipe", func(t *testing.T) { requireOffers(t, "Makefile", inRecipe, 1, tc.want) })
		t.Run(tc.name+" in a fence", func(t *testing.T) { requireOffers(t, "a.md", "```sh\n"+tc.text+"\n```\n", 1, tc.want) })
		if !strings.Contains(tc.text, "\n") {
			t.Run(tc.name+" in a line of YAML", func(t *testing.T) { requireOffers(t, "a.yml", "- run: "+tc.text+"\n", 0, tc.want) })
			t.Run(tc.name+" in a define", func(t *testing.T) {
				requireOffers(t, "Makefile", "define run\n"+strings.ReplaceAll(tc.text, "$", "$$")+"\nendef\n", 1, tc.want)
			})
		}
	}
	for _, tc := range []struct {
		name, file, text string
		want             []int
	}{
		{"variable of Make", "Makefile", "RUN = docker run --privileged image && echo \"never use it\"\n", []int{1}},
		{"reference of Make", "Makefile", "x:\n\techo \"$(if $(P),--privileged) is not the fix\"\n", []int{2}},
		{"reference of Make as the program", "Makefile", "x:\n\t$(RUN) echo \"never use --privileged\"\n", []int{2}},
		{"rule with its recipe", "Makefile", "x: ; docker run --privileged image && echo \"never use it\"\n", []int{1}},
		{"printed warning on the line of a rule", "Makefile", "x: ; @echo \"never use --privileged\"\n", nil},
		{"argument in a list of YAML", "a.yml", "args:\n  - --privileged\n  - never use it\n", []int{2}},
		{"key of YAML", "a.yml", "--privileged: never use it\n", []int{1}},
		{"block of YAML whose lines are joined", "a.yml", "- run: >\n    docker run image\n    echo never use --privileged\n", []int{3}},
		{"block behind another one", "a.yml", "- run: |\n    echo 'a\n- run: |\n    echo \"never use --privileged\"\n", nil},
		{"fence behind another one", "a.md", "```\necho 'a\n```\n\n```\necho \"never use --privileged\"\n```\n", nil},
	} {
		t.Run(tc.name, func(t *testing.T) { requireOffers(t, tc.file, tc.text, 0, tc.want) })
	}
}

// The memory that a line takes grows as its length does, and not as the square of it.
func TestPrivilegedReadsALongLineInOneCopy(t *testing.T) {
	const short, factor = 4 * 1024, 16
	for _, tc := range []struct{ name, start, part, end string }{
		{"a word", "", "a", ""},
		{"words", "", "run image ", ""},
		{"a quote", "echo '", "never use it ", "'"},
		{"escaped characters", "", `\a`, ""},
		{"text around substitutions", "echo ", "a$(b)", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			allocated := func(length int) uint64 {
				line := tc.start + strings.Repeat(tc.part, length/len(tc.part)) + tc.end
				reader := shellReader{rel: "a.sh"}
				var before, after runtime.MemStats
				runtime.ReadMemStats(&before)
				parts := reader.readEachWay(line)
				runtime.ReadMemStats(&after)
				if len(parts[0].passages) == 0 {
					t.Fatal("the line has no passage")
				}
				return after.TotalAlloc - before.TotalAlloc
			}
			few, many := allocated(short), allocated(short*factor)
			if many > 4*factor*few { // the square would be factor*factor
				t.Errorf("%d bytes for %d characters, and %d bytes for %d times as many", few, short, many, factor)
			}
		})
	}
}

// The memory that a block takes grows as the number of its mentions does.
func TestPrivilegedJudgesManyMentionsInOneCopy(t *testing.T) {
	const few, factor = 64, 16
	allocated := func(mentions int) uint64 {
		block := slices.Repeat([]string{"Never use --privileged.", "Use --privileged."}, mentions/2)
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		offers := mentionsWithoutWarning(block)
		runtime.ReadMemStats(&after)
		if len(offers) != mentions/2 {
			t.Fatalf("%d offers in %d mentions, want half of them", len(offers), mentions)
		}
		return after.TotalAlloc - before.TotalAlloc
	}
	short, long := allocated(few), allocated(few*factor)
	if long > 4*factor*short { // the square would be factor*factor
		t.Errorf("%d bytes for %d mentions, and %d bytes for %d times as many", short, few, long, factor)
	}
}

// A sentence has the same answer in a long text as by itself, whichever one is next to it.
func TestPrivilegedJudgesASentenceOfALongTextAsByItself(t *testing.T) {
	parts := []struct {
		lines []string
		want  []int
	}{
		{[]string{"Never use --privileged."}, nil},
		{[]string{"Use --privileged."}, []int{0}},
		{[]string{"Do not", "use --privileged; --privileged is dangerous."}, nil},
		{[]string{"--privileged is not allowed!"}, nil},
		{[]string{"If --privileged is not allowed,", "the mount fails."}, []int{0}},
		{[]string{"The mount fails", "if --privileged is not allowed."}, []int{1}},
		{[]string{"If --privileged is not allowed, and", "--privileged is not used, the mount fails."}, []int{0, 1}},
		{[]string{"If --privileged is not allowed, the mount works."}, nil},
		{[]string{"The mount fails.", "If --privileged is not allowed, use a device."}, nil},
		{[]string{"If --privileged is not allowed, use a device.", "The mount fails."}, nil},
		{[]string{"The mount fails if it is unset?--privileged is not allowed."}, nil},
		{[]string{"The mount fails if --privileged is not allowed..."}, []int{0}},
	}
	var text []string
	var want []int
	add := func(i int) {
		for _, line := range parts[i].want {
			want = append(want, len(text)+line)
		}
		text = append(text, parts[i].lines...)
	}
	for i, part := range parts {
		if got := mentionsWithoutWarning(part.lines); !slices.Equal(got, part.want) {
			t.Errorf("offers in lines %v, want %v for %q", got, part.want, part.lines)
		}
		for next := range parts {
			add(i)
			add(next)
		}
	}
	if got := mentionsWithoutWarning(text); !slices.Equal(got, want) {
		t.Errorf("offers in lines %v of the long text, want %v", got, want)
	}
}

// A line that cannot be read takes nothing away from the blocks before it. Only the block
// it can carry on is left out, because a warning can stand in it.
func TestPrivilegedKeepsWhatStandsBeforeAReadError(t *testing.T) {
	tooLong := strings.Repeat("x", 2*1024*1024) // more than the line buffer holds
	for _, tc := range []struct {
		name, file, text string
		// want is what is reported in front of the error, and whole what is without one.
		want, whole []int
	}{
		{"offer on a page", "a.md", "Run it with --privileged.\n\nMore.\n", []int{1}, []int{1}},
		{"offer in a script", "a.sh", "docker run --privileged image\necho done\n", []int{1}, []int{1}},
		{"offers in two blocks", "a.md", "Use --privileged.\n\n- Use --privileged.\n\n", []int{1, 3}, []int{1, 3}},
		{"offer in a comment above a command", "a.sh", "# Use --privileged.\nrun\n", []int{1}, []int{1}},
		{"warning in a block", "a.md", "--privileged grants everything,\nso do not use --privileged.\n\n", nil, nil},

		{"command in front of the error", "a.sh", "docker run --privileged image\n", []int{1}, []int{1}},
		{"command of a fence in front of the error", "a.md", "```sh\ndocker run --privileged image\n", []int{2}, []int{2}},
		{"heading in front of the error", "a.md", "# Use --privileged\n", []int{1}, []int{1}},
		{"row in front of the error", "a.md", "| Use --privileged |\n", []int{1}, []int{1}},

		{"command in a comment that the error cuts off", "a.sh", "cat <<EOF\n# never use $(docker run --privileged image)\n", []int{2}, []int{2}},
		{"text that the error cuts off", "a.md", "Use --privileged.\n\nUse --privileged.\nMore.\n", []int{1}, []int{1, 3}},
		{"comment that the error cuts off", "a.sh", "run --privileged\n# Use --privileged.\n", []int{1}, []int{1, 2}},
		{"comment of a fence that the error cuts off", "a.md", "```sh\n# Use --privileged.\n", nil, []int{2}},
		{"print that the error cuts off", "a.sh", "{ echo \"never use --privileged\"\n", nil, nil},
		{"text whose warning the error cuts off", "a.md", "--privileged grants everything,\n", nil, []int{1}},
		{"text with a # that the error cuts off", "a.md", "#1: use --privileged.\n", nil, []int{1}},
		{"error in the first line", "a.md", "", nil, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			requireOffers(t, tc.file, tc.text, 0, tc.whole)

			root := newTree(t, map[string]string{tc.file: tc.text + tooLong + "\nUse --privileged.\n"})
			result, err := PrivilegedAsRemedy().Scan(root)
			if !errors.Is(err, bufio.ErrTooLong) {
				t.Fatalf("Scan = %v, want %v", err, bufio.ErrTooLong)
			}
			var got []int
			for _, finding := range result.Findings {
				got = append(got, finding.Line)
			}
			if !slices.Equal(got, tc.want) {
				t.Errorf("reported lines %v, want %v", got, tc.want)
			}
			if len(result.Examined) > 0 {
				t.Errorf("examined = %v, want none", result.Examined)
			}

			var out strings.Builder
			if err := Report(&out, root, []Scanner{PrivilegedAsRemedy()}); !errors.Is(err, bufio.ErrTooLong) {
				t.Errorf("Report = %v, want %v", err, bufio.ErrTooLong)
			}
			for _, finding := range result.Findings {
				if !strings.Contains(out.String(), finding.String()) {
					t.Errorf("the report has no %q", finding)
				}
			}
		})
	}
}

// Behind any other error than a long line, the last line can be half of one.
func TestPrivilegedLeavesOutALineThatAnErrorCanHaveCut(t *testing.T) {
	reader := shellReader{rel: "a.sh"}
	var lines []pageLine
	for _, line := range []string{"docker run --privileged image", `echo "Use --privileged`} {
		lines = append(lines, pageLine{text: line, isScript: true, parts: reader.readEachWay(line)})
	}
	for _, tc := range []struct {
		name string
		err  error
		want []string
	}{
		{"no error", nil, []string{"a.sh:1", "a.sh:2"}},
		{"a line that is too long", bufio.ErrTooLong, []string{"a.sh:1", "a.sh:2"}},
		{"another error", errors.New("the disk is gone"), []string{"a.sh:1"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := locations(privilegedIn("a.sh", lines, tc.err)); !slices.Equal(got, tc.want) {
				t.Errorf("findings = %v, want %v", got, tc.want)
			}
			if got := privilegedIn("a.sh", nil, tc.err); len(got) > 0 {
				t.Errorf("findings = %v without a line, want none", got)
			}
		})
	}
}

// requireOffers requires the lines of a file that offer the flag, counted behind the first
// above ones.
func requireOffers(t *testing.T, name, text string, above int, want []int) {
	t.Helper()
	result, err := PrivilegedAsRemedy().Scan(newTree(t, map[string]string{name: text}))
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	var got []int
	for _, finding := range result.Findings {
		got = append(got, finding.Line-above)
	}
	if !slices.Equal(got, want) {
		t.Errorf("reported lines %v, want %v for %q", got, want, text)
	}
}

// TestPrivilegedReadsAQuotedScalar gives the same script in each style of quotes that YAML
// has, and in each place where a value can stand.
func TestPrivilegedReadsAQuotedScalar(t *testing.T) {
	inDouble := strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`, "\t", `\t`)
	for _, tc := range []struct {
		name, script string
		want         []int
	}{
		{"a printed warning", `echo "Do not use --privileged"`, nil},
		{"a printed warning in single quotes", `echo 'Do not use --privileged'`, nil},
		{"a printed warning without quotes", `echo Do not use --privileged`, nil},
		{"a printed warning with an apostrophe", `echo "it's wrong: never use --privileged"`, nil},
		{"a printed warning with a backslash", `printf '%s: never use --privileged\n' "$0"`, nil},
		{"a printed warning behind a command", `docker run image && echo "never use --privileged"`, nil},
		{"a printed warning with a number sign", `echo "issue #1: never use --privileged"`, nil},
		{"a printed warning in front of a comment", `echo "never use --privileged" # it's a hint`, nil},
		{"a warning in a comment", `docker run image # never use --privileged`, nil},

		{"a command", `docker run --privileged image`, []int{1}},
		{"a warning in the next command", `docker run --privileged image && echo "never use it"`, []int{1}},
		{"a warning in the comment", `docker run --privileged image # never use it`, []int{1}},
		{"a flag by itself", `--privileged`, []int{1}},
		{"a printed offer", `echo "Use --privileged"`, []int{1}},
		{"an offer in a comment", `docker run image # use --privileged`, []int{1}},
		{"a warning that goes to a shell", `echo "never use --privileged" | sh`, []int{1}},
		{"a warning in a quote that stays open", `echo "never use --privileged`, []int{1}},
		{"a warning that a backslash carries on", `echo never use --privileged \`, []int{1}},
		{"a comment that is not sure", `a=(b)#never use --privileged`, []int{1}},
	} {
		for style, scalar := range map[string]string{
			"single quotes": "'" + strings.ReplaceAll(tc.script, "'", "''") + "'",
			"double quotes": `"` + inDouble.Replace(tc.script) + `"`,
		} {
			for place, line := range map[string]string{
				"with a key":                   "run: " + scalar,
				"as a list item":               "  - run: " + scalar,
				"as a list item without a key": "  - " + scalar,
				"with a comment behind it":     "  - run: " + scalar + " # it's a step",
			} {
				t.Run(tc.name+" in "+style+" "+place, func(t *testing.T) { requireOffers(t, "a.yml", line+"\n", 0, tc.want) })
			}
		}
	}

	for _, tc := range []struct {
		name, text string
		want       []int
	}{
		{"line end in front of a warning", `run: "docker run image\necho \"never use --privileged\""`, nil},
		{"line end in front of a command", `run: "echo \"never use it\"\ndocker run --privileged image"`, []int{1}},
		{"line end behind a comment", `run: "true # never use it\ndocker run --privileged image"`, []int{1}},
		{"line end in a quote", `run: "echo '\nnever use --privileged\n' >&2"`, nil},
		{"line end in a quote that goes to a shell", `run: "echo '\nnever use --privileged\n' | sh"`, []int{1}},
		{"line end in a document", `run: "cat >&2 <<EOF\nnever use --privileged\nEOF"`, nil},
		{"line end in a document for a shell", `run: "sh <<EOF\nnever use --privileged\nEOF"`, []int{1}},
		{"line end that is no escape", `run: 'echo never\ndocker run --privileged image'`, []int{1}},
		{"tab and a slash", `run: "echo\t\"never use --privileged, see docs\/run\""`, nil},

		{"escape that is not known", `run: "echo \x41: never use --privileged"`, []int{1}},
		{"backslash at the end of the line", `run: "echo never use --privileged \`, []int{1}},
		{"double quote that does not end", `run: "echo never use --privileged`, []int{1}},
		{"single quote that does not end", `run: 'echo never use --privileged''`, []int{1}},
		{"text behind double quotes", `run: "echo" never use --privileged`, []int{1}},
		{"text behind single quotes", `run: 'echo' never use --privileged`, []int{1}},
		{"number sign close behind the quote", `run: "echo"#never use --privileged`, []int{1}},

		{"warning in the comment of YAML", `run: "docker run image" # never use --privileged`, nil},
		{"offer in the comment of YAML", `run: "docker run image" # use --privileged`, []int{1}},
		{"warning in the comment of YAML only", `run: "docker run --privileged image" # never use it`, []int{1}},
		{"offer between two comments", `run: "true # use --privileged" # never use it`, []int{1}},

		{"quote within the value", `run: echo "never use --privileged"`, nil},
		{"quote that opens the first word", `- run: "docker" run --privileged image`, []int{1}},
		{"line that carries on another one", "run: docker run image\n  'echo \"never use --privileged\"'", []int{2}},
	} {
		t.Run(tc.name, func(t *testing.T) { requireOffers(t, "a.yml", tc.text+"\n", 0, tc.want) })
	}
}
