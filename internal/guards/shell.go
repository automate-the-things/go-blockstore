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
	var findings []Finding
	reader := shellReader{rel: rel}
	err := scanLines(root, rel, func(number int, previous, line string) {
		if !reader.isFailOpen(line) || strings.Contains(line, failOpenMarker) || strings.Contains(previous, failOpenMarker) {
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

// shellReader follows the shell text of one file from line to line. It is no
// shell parser. It does not see:
//
//   - a quote inside "$( )" within double quotes, nor \' within $' '. Each can
//     turn inside and outside round until the next quote, or the block, ends.
//   - a quote that spans lines of a here-document, or lines of YAML outside a
//     block scalar.
//   - a here-document whose operator and "$(" are on two lines of one quote.
//   - a swallow behind a "#" in a quote that the line opens and leaves open, when
//     a quote is wrongly taken as open where the line starts.
type shellReader struct {
	rel string
	// quote is the one that the lines so far leave open, or 0.
	quote byte
	// inWord: the last line ends within an unquoted word, which the next one carries on.
	inWord bool
	// documents has the ends of the here-documents that are still to come.
	documents []string
	// inBlock: the last line was in a YAML block scalar, or opened one, or was in
	// a recipe. A YAML block has the indent of its first line; until that is
	// read, indent is negative and parent has the indent of the key.
	inBlock        bool
	indent, parent int
	// isContinued: the last line ended with a backslash that joins the next to it.
	isContinued bool
}

// isFailOpen reports whether the next line of the file swallows an exit status.
// The line is also judged by itself, so that a quote which is followed wrongly
// can hide nothing that one line with all its quotes closed shows.
func (r *shellReader) isFailOpen(line string) bool {
	text, isShell := r.shellText(line)
	switch {
	case !isShell:
		r.quote, r.inWord, r.documents = 0, false, nil
	case len(r.documents) > 0:
		r.inWord = false
		// The body has no quotes. Leading tabs are dropped for "<<-".
		if strings.TrimLeft(text, "\t") == r.documents[0] {
			r.documents = r.documents[1:]
		}
	default:
		followed := r.quote != 0
		var code string
		code, r.quote, r.inWord, r.documents = stripShellComment(text, r.quote, r.inWord)
		if swallowsExit(code) {
			return true
		}
		if _, open, _, _ := stripShellComment(text, 0, false); followed && open != 0 {
			return false // by itself the line has its quotes inside out
		}
	}
	return isFailOpen(text)
}

// blockScalar is the end of a YAML line that opens a block scalar.
var blockScalar = regexp.MustCompile(`\s[|>][-+1-9]{0,2}\s*$`)

// shellText returns a line without the indent of its YAML block or the prefixes of
// its recipe, and whether a quote can be open across it: in a script always, in YAML within one block
// scalar and in a Makefile within one recipe.
func (r *shellReader) shellText(line string) (text string, isShell bool) {
	switch {
	case hasExt(r.rel, ".sh"):
		return line, true
	case !hasExt(r.rel, ".yml", ".yaml"):
		continues := r.isContinued
		r.inBlock = strings.HasPrefix(line, "\t") || r.inBlock && continues
		// Of two backslashes the first one escapes the second.
		r.isContinued = (len(line)-len(strings.TrimRight(line, "\\")))%2 == 1
		switch {
		case !continues:
			line = withoutRecipePrefixes(line)
		case r.inBlock: // Make takes one tab of a continued line away
			line = strings.TrimPrefix(line, "\t")
		}
		return line, r.inBlock
	case strings.TrimSpace(line) == "":
		return "", r.inBlock
	}
	indent := len(line) - len(strings.TrimLeft(line, " "))
	if r.inBlock && r.indent < 0 && indent > r.parent {
		r.indent = indent
	}
	if r.inBlock && r.indent >= 0 && indent >= r.indent {
		return line[r.indent:], true
	}
	code, _, _, _ := stripShellComment(line, 0, false)
	r.inBlock, r.indent, r.parent = blockScalar.MatchString(code), -1, indent
	return line, false
}

// withoutRecipePrefixes returns the first line of a recipe command as the shell gets
// it: Make takes the tab, and every "@", "-" and "+" with the blanks around them, away.
// Any other line is returned as it is.
func withoutRecipePrefixes(line string) string {
	if !strings.HasPrefix(line, "\t") {
		return line
	}
	return strings.TrimLeft(line, "\t @-+")
}

// isFailOpen reports whether a line swallows an exit status outside a comment.
// Text that a line only prints counts, because another file can run it.
func isFailOpen(line string) bool {
	code, _, _, _ := stripShellComment(line, 0, false)
	return swallowsExit(code)
}

// swallowsExit reports whether code has one of the failOpenPatterns.
func swallowsExit(code string) bool {
	return slices.ContainsFunc(failOpenPatterns, func(pattern string) bool { return strings.Contains(code, pattern) })
}

// hereDocument is the operator of a here-document and the word that ends it.
var hereDocument = regexp.MustCompile(`^<<-?[ \t]*(?:\\?([A-Za-z_][\w.-]*)|'([^']+)'|"([^"]+)")`)

// stripShellComment returns the part of a line that is executed: everything
// before a "#" that starts a word outside quotes. Any other "#", as in "$#",
// "${#list[@]}" or a quoted string, is part of the command.
//
// quote is the one that is open where the line starts, or 0, and open is the one
// that is open where it ends. inWord tells that the line carries on an unquoted word
// of the line before it, and goesOn that the next line does so with this one.
// documents has the ends of the here-documents that the line starts.
func stripShellComment(line string, quote byte, inWord bool) (code string, open byte, goesOn bool, documents []string) {
	wordStart := !inWord
	for i := 0; i < len(line); i++ {
		c := line[i]
		if c == '<' && startsDocument(line[:i], quote) {
			if word := hereDocument.FindStringSubmatch(line[i:]); word != nil {
				documents = append(documents, word[1]+word[2]+word[3])
			}
		}
		switch {
		case c == '\\' && quote != '\'':
			if i == len(line)-1 { // it joins the next line to this one
				return line, quote, quote == 0 && !wordStart, documents
			}
			i++ // the next character is literal
		case quote != 0:
			if c == quote {
				quote = 0
			}
		case c == '\'' || c == '"':
			quote = c
		case c == '#' && wordStart:
			return line[:i], 0, false, documents
		}
		wordStart = quote == 0 && strings.IndexByte(" \t;&|()<>", c) >= 0
	}
	return line, quote, false, documents
}

// startsDocument reports whether "<<" after before can start a here-document: it
// is no here-string and no shift, and a command stands there.
func startsDocument(before string, quote byte) bool {
	if strings.HasSuffix(before, "<") || strings.Contains(before, "((") {
		return false
	}
	return quote == 0 || quote == '"' && (strings.Contains(before, "$(") || strings.Contains(before, "`"))
}
