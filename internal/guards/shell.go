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
	"regexp"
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
	// What echo prints is data only when nothing in the file runs printed text.
	textIsRun := false
	err := scanLines(root, rel, func(_ int, _, line string) {
		textIsRun = textIsRun || canRunText(line)
	})
	if err != nil {
		return nil, err
	}

	var findings []Finding
	err = scanLines(root, rel, func(number int, previous, line string) {
		swallows := isFailOpen(line) || textIsRun && hasFailOpen(stripShellComment(line))
		if !swallows || strings.Contains(line, failOpenMarker) || strings.Contains(previous, failOpenMarker) {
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

// isFailOpen reports whether a line swallows an exit status in a command
// position; comments and the text that echo prints do not count.
func isFailOpen(line string) bool {
	return hasFailOpen(withoutPrintedText(stripShellComment(line)))
}

// hasFailOpen reports whether code contains one of the failOpenPatterns.
func hasFailOpen(code string) bool {
	return slices.ContainsFunc(failOpenPatterns, func(pattern string) bool { return strings.Contains(code, pattern) })
}

var (
	// printsText is a command that only prints its arguments, as a line of a
	// script, a recipe or a workflow starts it. "printf -v" stores them instead.
	printsText = regexp.MustCompile(`^\s*(?:(?:-\s+)?run:\s+)?@?(?:echo|printf)\s+[^-\s]|^\s*(?:(?:-\s+)?run:\s+)?@?echo\s+-`)

	// runsText finds the ways in which text that one line prints becomes a
	// command on another. It is wide on purpose: a match only keeps a report.
	runsText = regexp.MustCompile(strings.Join([]string{
		`\b(?:eval|trap|source|ssh|su|xargs|parallel|crontab|chmod)\b|\$\{?SHELL\b`,
		`\b(?:ba|da|k|z|a)?sh\s+(?:-|<|["']?\$)`,                                // sh -c, sh <<<, sh "$file"
		`\|[^|;]*\b(?:(?:ba|da|k|z|a)?sh|sudo|env|exec|docker|podman|chroot)\b`, // | sudo sh
		`(?:[})]|\b(?:done|fi|esac))["']?\s*(?:\||[0-9&]*>|<)`,                  // a block with a pipe or a redirect
		`>\s*\S*\.sh\b|[<>]\(|^\s*\|`,                                           // > run.sh, <(...), a pipe that goes on
	}, "|"))
)

// canRunText reports whether a line can make a command of text printed on another
// line of its file. An open quote or a continued line counts: the next line is
// then not what it looks like.
func canRunText(line string) bool {
	code := stripShellComment(line)
	_, _, complete := splitCommands(code)
	return !complete || runsText.MatchString(code)
}

// withoutPrintedText drops the quoted arguments of echo and printf from a line
// when they are certain to be data. A line with a pipe, a redirect, a
// substitution, a block, an open quote or a continuation stays as it is.
func withoutPrintedText(code string) string {
	commands, simple, complete := splitCommands(code)
	if !simple || !complete {
		return code
	}
	var kept strings.Builder
	for _, command := range commands {
		// make expands $(...) in any quotes, the shell in double quotes.
		if !printsText.MatchString(command.text) || strings.ContainsAny(command.text, "$`") {
			kept.WriteString(command.text)
		} else {
			kept.WriteString(command.unquoted)
		}
		kept.WriteString(command.separator)
	}
	return kept.String()
}

// shellCommand is one command of a line: its text, the text without what is in
// quotes, and the operator that ends it.
type shellCommand struct{ text, unquoted, separator string }

// splitCommands splits a line at each ";", "&&" and "||" outside quotes. simple is
// false when anything else can take the output of a command or run a part of it,
// complete is false when the line ends in a quote or with a backslash.
func splitCommands(code string) (commands []shellCommand, simple, complete bool) {
	var (
		quote    byte
		unquoted []byte
		start    int
	)
	simple, complete = true, true
	for i := 0; i < len(code); i++ {
		c := code[i]
		switch {
		case c == '\\' && quote != '\'':
			i++
			complete = i < len(code)
			continue
		case quote != 0:
			if c == quote {
				quote = 0
			}
			continue
		case c == '\'' || c == '"':
			quote = c
			continue
		case strings.HasPrefix(code[i:], ">&2"):
			i += len(">&2") - 1
			continue
		case c == ';' || strings.HasPrefix(code[i:], "&&") || strings.HasPrefix(code[i:], "||"):
			separator := code[i : i+1]
			if c != ';' {
				separator = code[i : i+2]
			}
			commands = append(commands, shellCommand{code[start:i], string(unquoted), separator})
			i += len(separator) - 1
			start, unquoted = i+1, nil
			continue
		case strings.IndexByte("|&<>(){}`", c) >= 0:
			simple = false
		}
		unquoted = append(unquoted, c)
	}
	commands = append(commands, shellCommand{code[start:], string(unquoted), ""})
	return commands, simple, complete && quote == 0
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
