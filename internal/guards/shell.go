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
	"strings"
)

// failOpenMarker annotates a deliberate exit-swallow with its reason.
const failOpenMarker = "guard:fail-open"

// fleetManagedFiles are template-deployed files this repository cannot annotate; matched by exact path.
var fleetManagedFiles = map[string]struct{}{
	".github/workflows/automerge.yml": {},
}

// failOpenPatterns are the shell constructions that turn a failed command into
// a successful one.
var failOpenPatterns = []string{"|| true", "||true", "|| :", "||:"}

// FailOpenShell refuses a swallowed exit status in shell without a stated
// reason.
//
// # The rule
//
// `cmd || true` makes a FAILING command indistinguishable from a succeeding
// one, and when its output is then consumed, an unreadable answer becomes an
// empty answer. That is not a hypothetical here: a host-safety guard in this
// repository used `... | grep -c ... || true`, so a failing dmsetup read
// reported "no mappings" — the guard passed by being unable to look.
//
// # It requires an annotation rather than forbidding the construction
//
// Plenty of uses are correct. `grep ... || true` around a list that is
// legitimately empty is right, and a scanner that refused it outright would be
// suppressed within a week — which is the real failure mode of a strict guard,
// and worse than not having one, because a suppressed guard still looks like
// coverage.
//
// So the rule is: swallow the exit if you mean to, and say why on the line or
// the one above it:
//
//	vgs --noheadings -o vg_name 2>/dev/null || true  # guard:fail-open an absent vgs means no groups
//
// The annotation is greppable, travels with the code, and turns a silent
// decision into a reviewable one.
func FailOpenShell() Scanner {
	return Scanner{
		Name: "no-unexplained-fail-open",
		What: "a swallowed exit status makes a failing command look like a clean one",
		Scan: func(root string) (Result, error) {
			return scanFiles(root, func(rel string) bool {
				_, managed := fleetManagedFiles[rel]
				return !managed && isShellBearing(rel)
			}, scanShellForFailOpen)
		},
	}
}

// scanShellForFailOpen reads one file and reports unexplained exit-swallows.
func scanShellForFailOpen(root, rel string) ([]Finding, error) {
	var findings []Finding
	err := scanLines(root, rel, func(number int, previous, line string) {
		if !isFailOpen(line) || strings.Contains(line, failOpenMarker) || strings.Contains(previous, failOpenMarker) {
			return
		}
		findings = append(findings, Finding{
			File: rel, Line: number,
			Message: "this swallows the command's exit status, so a FAILING command is indistinguishable from a " +
				"clean one — and if its output is consumed, an unreadable answer becomes an empty answer. " +
				"Either handle the failure, or keep it and say why with a `# " + failOpenMarker + " <reason>` " +
				"comment on this line or the one above.",
		})
	})
	if err != nil {
		return nil, err
	}
	return findings, nil
}

// isFailOpen reports whether a line swallows an exit status outside a comment.
// Text that a line only prints counts, because another file can run it.
func isFailOpen(line string) bool {
	code := stripShellComment(line)
	return slices.ContainsFunc(failOpenPatterns, func(pattern string) bool { return strings.Contains(code, pattern) })
}

// stripShellComment returns the part of a line that is executed: everything
// before a "#" that starts a word outside quotes. Any other "#", as in "$#",
// "${#list[@]}" or a quoted string, is part of the command.
//
// It sees one line at a time. A quote left open on the line hides a later
// comment, so the error is on the side of reporting.
func stripShellComment(line string) string {
	var quote byte
	wordStart := true
	for i := 0; i < len(line); i++ {
		c := line[i]
		switch {
		case c == '\\' && quote != '\'':
			i++ // the next character is literal
		case quote != 0:
			if c == quote {
				quote = 0
			}
		case c == '\'' || c == '"':
			quote = c
		case c == '#' && wordStart:
			return line[:i]
		}
		wordStart = quote == 0 && strings.IndexByte(" \t;&|()<>", c) >= 0
	}
	return line
}
