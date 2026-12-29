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
	"slices"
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
