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

// scanShellForFailOpen reads one file and reports unexplained exit-swallows, also those
// before a line that cannot be read.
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
	return findings, err
}

// shellReader follows the shell text of one file from line to line. It is no
// shell parser. Inside "$( )" the quoting starts afresh. Where the
// end of such a substitution is not sure, no comment is taken away any more until the
// script, the block or the recipes end. So a swallow is reported there, and so is a
// comment that mentions one. That is the case behind a "case", whose patterns have a
// lone ")", behind a backquote, and behind the rest of what losesTrack names.
//
// In the body of a here-document a "#" starts no comment. What stands behind it is left out
// all the same, because it is a comment in the script that the document makes. Only a
// substitution there counts, which the shell runs unless the end of the document is quoted.
// Where the end of it is not sure, or it has a here-document of its own, all that follows
// counts until the document ends.
//
// It does not see:
//
//   - a quote inside "` `" within double quotes, nor \' within $' ' outside a
//     substitution. Each can turn inside and outside round until the next quote, or
//     the block, ends.
//   - a quote that spans lines of a here-document, or lines of YAML outside a
//     block scalar.
//   - what an escape of YAML stands for that yamlEscapes does not have, nor that quotes
//     are those of YAML behind a key in quotes, a tag or an anchor.
//   - a here-document whose operator and "`" are on two lines of one quote.
//   - in a define that is no recipe, that a tab before the end of a "<<" document
//     keeps it open. In a recipe the shell does not get that tab.
//   - a swallow behind a "#" that starts a word in a quote which the line opens,
//     closed or not, when a quote is wrongly taken as open where the line starts.
//   - that a word goes on behind the ")" of an array or of a pattern, as in "a=(b)#c"
//     and "!(a)#b" outside a substitution.
//   - in a Makefile, what .RECIPEPREFIX changes, nor that a line with a tab is no
//     recipe when no rule is open. Such a line is read as a recipe.
type shellReader struct {
	rel string
	// shell is what the shell text so far leaves open, and commands has its commands.
	shell    shellState
	commands commandReader
	// inBlock: the last line was in a YAML block scalar, or opened one, or was in
	// a recipe. A YAML block has the indent of its first line; until that is
	// read, indent is negative and parent has the indent of the key.
	inBlock        bool
	indent, parent int
	// isContinued: the last line ended with a backslash that joins the next to it.
	isContinued bool
	// makeText has the lines that the next line of a Makefile continues, outside a recipe.
	makeText string
	// defines is the number of defines that are open.
	defines int
}

// reading is a part of a line as the shell or Make takes it.
type reading struct {
	// command is what is run or set.
	command string
	// comment is what stands behind the command, with its "#".
	comment string
	// passages has the text of the command by the place where it stands. Without them
	// that place is not known, or it is no shell.
	passages []passage
	// isGuess: another reading of the line is the likely one.
	isGuess bool
	// isRun: the shell runs the command, although it can stand on a line that starts with a
	// "#", because that line is in a here-document.
	isRun bool
}

// behindCommand returns the reading of text whose command is the start of it.
func behindCommand(text, command string) reading {
	return reading{command: command, comment: text[len(command):]}
}

// isFailOpen reports whether the next line of the file swallows an exit status.
func (r *shellReader) isFailOpen(line string) bool {
	return slices.ContainsFunc(r.read(line), func(part reading) bool { return swallowsExit(part.command) })
}

// read returns the parts of the next line of the file.
func (r *shellReader) read(line string) []reading {
	if !hasExt(r.rel, ".sh", ".yml", ".yaml") {
		return r.readMake(line)
	}
	text, isShell := r.shellText(line)
	parts := r.readText(text, isShell)
	if isShell {
		return parts
	}
	return readScalar(text, parts[0])
}

// readEachWay is read for a guard that a comment must not mislead. Where it is not sure
// what is open, or the text can be a script by itself, as in "bash -c '" and in a
// "$(shell )", it adds the command that each quote, and none, leaves.
func (r *shellReader) readEachWay(line string) []reading {
	isOpen := func() bool { return r.shell.isLost || len(r.shell.open) > 0 || len(r.shell.documents) > 0 }
	isUnsure := isOpen()
	parts := r.read(line)
	isMakeText := !hasExt(r.rel, ".sh", ".yml", ".yaml") && !r.inBlock
	if isUnsure || isOpen() || isMakeText {
		for _, open := range []string{"", `"`, "'"} {
			command := stripShellComment(line, &shellState{open: []byte(open), isPlain: true})
			parts = append(parts, reading{command: command, isGuess: true})
		}
	}
	return parts
}

// readText reads a line of shell, or of text that can hold some. Reading what is left
// without the comment once more with no quote open could only take more away, so it is
// not done. The first reading is the line. In a here-document another one has what the
// shell runs, also behind a "#", which starts no comment there.
func (r *shellReader) readText(text string, isShell bool) []reading {
	switch {
	case !isShell:
		r.closeShell()
		r.commands.isLost = r.inBlock && foldedScalar.MatchString(stripLineComment(text))
		return []reading{r.readLine(text)}
	case r.shell.isLost:
		return []reading{{command: text}}
	case len(r.shell.documents) > 0:
		r.shell.inWord = false
		// The body has no quotes. Text that a line only prints counts, because another
		// file can run it.
		document := &r.shell.documents[0]
		if document.isEndedBy(text) {
			r.shell.documents = r.shell.documents[1:]
		}
		line := behindCommand(text, stripLineComment(text))
		line.passages = document.passages(line.command)
		isUnsure := document.inner != nil && document.inner.isLost
		parts := []reading{line, {command: document.runs(text, r.shell.isMake), isRun: !isUnsure}}
		if isUnsure { // the substitution can have ended, so the line is read as text too
			parts = append(parts, reading{command: new(openDocument).runs(text, r.shell.isMake), isRun: true})
		}
		return parts
	}
	r.shell.isMake = !hasExt(r.rel, ".sh", ".yml", ".yaml")
	line := behindCommand(text, stripShellComment(text, &r.shell))
	line.passages = r.readCommands(line.command)
	return []reading{line}
}

// closeShell forgets what the shell text so far leaves open.
func (r *shellReader) closeShell() {
	r.shell, r.commands = shellState{}, commandReader{}
}

// yamlKey is what stands in front of a command on a line of YAML.
var yamlKey = regexp.MustCompile(`^\s*(?:- +)*(?:[\w-]+: +)?`)

// foldedScalar opens a block scalar whose lines are joined with blanks.
var foldedScalar = regexp.MustCompile(`\s>[-+1-9]{0,2}\s*$`)

// readLine returns the reading of a line by itself.
func (r *shellReader) readLine(text string) reading {
	line := behindCommand(text, stripLineComment(text))
	command := line.command
	if hasExt(r.rel, ".yml", ".yaml") {
		command = command[len(yamlKey.FindString(command)):]
	} else {
		command = withoutReferences(command)
	}
	var commands commandReader
	passages := commands.read(command)
	if !commands.isOpen() && !commands.isContinued {
		line.passages = passages
	}
	return line
}

// yamlEscapes has what a backslash and the next character stand for in a scalar in double
// quotes. Any other escape is not known here.
var yamlEscapes = map[byte]byte{'"': '"', '\\': '\\', '/': '/', 'n': '\n', 't': '\t'}

// decodeScalar returns the text of a scalar in quotes, which value starts with, and the
// comment behind it. isClear is false when it does not end on the line, has an escape that
// is not known, or has anything but a comment behind it.
func decodeScalar(value string) (script, comment string, isClear bool) {
	quote := value[0]
	var text strings.Builder
	for i := 1; i < len(value); i++ {
		switch c := value[i]; {
		case c == '\'' && quote == c && strings.HasPrefix(value[i+1:], "'"):
			text.WriteByte(c)
			i++
		case c == quote:
			behind := value[i+1:]
			comment = strings.TrimLeft(behind, " \t")
			return text.String(), comment, comment == "" || comment[0] == '#' && comment != behind
		case c == '\\' && quote == '"':
			i++
			if i == len(value) {
				return "", "", false
			}
			decoded, isKnown := yamlEscapes[value[i]]
			if !isKnown {
				return "", "", false
			}
			text.WriteByte(decoded)
		default:
			text.WriteByte(c)
		}
	}
	return "", "", false
}

// readScalar returns the readings of a line of YAML. Where quotes stand around the whole
// value, the shell gets the text in them, which can have more than one line. line is the
// reading of the line as it is written, which stays when that text is not clear. Without a
// key or the mark of an item the line can carry on another one, so it stays there too.
func readScalar(text string, line reading) []reading {
	key := yamlKey.FindString(text)
	value := text[len(key):]
	if strings.TrimSpace(key) == "" || !strings.HasPrefix(value, `"`) && !strings.HasPrefix(value, "'") {
		return []reading{line}
	}
	script, comment, isClear := decodeScalar(value)
	if !isClear {
		line.passages = nil
		return []reading{line}
	}
	var parts []reading
	shell := shellReader{rel: ".sh"}
	for _, scriptLine := range strings.Split(script, "\n") {
		for _, part := range shell.read(scriptLine) {
			// The "#" may be no comment where the two readers differ, or in "a=(b)#c".
			if part.comment != "" && (shell.commands.isLost || strings.HasSuffix(part.command, ")")) {
				part = reading{command: part.command + part.comment}
			}
			parts = append(parts, part)
		}
	}
	if shell.shell.isLost || shell.commands.isOpen() || shell.commands.isContinued {
		for i := range parts {
			parts[i].passages = nil
		}
	}
	return append(parts, reading{comment: comment})
}

// readCommands returns the passages of the next line of a script, or none when it is not
// clear what is open. The two readers follow the quotes each in its own way, so where they
// differ it is not clear.
func (r *shellReader) readCommands(command string) []passage {
	isUnclear := r.commands.isLost || r.shell.isLost || r.shell.reference != ""
	if r.shell.isMake {
		command = withoutReferences(command)
	}
	passages := r.commands.read(command)
	if isUnclear || r.commands.isOpen() != (len(r.shell.open) > 0) {
		r.commands.isLost = true
		return nil
	}
	if len(r.commands.documents) == len(r.shell.documents) {
		for i, command := range r.commands.documents {
			r.shell.documents[i].command = command
		}
	}
	return passages
}

// withoutReferences returns a recipe as the shell gets it, with a plain character for each
// reference of Make, whose text is not known.
func withoutReferences(recipe string) string {
	var text strings.Builder
	for i := 0; i < len(recipe); i++ {
		switch {
		case recipe[i] != '$':
			text.WriteByte(recipe[i])
		case strings.HasPrefix(recipe[i:], "$$"):
			text.WriteByte('$')
			i++
		default:
			text.WriteByte('x')
			i = referenceEnd(recipe, i) - 1
		}
	}
	return text.String()
}

// These recognize the lines of a Makefile that are no rule. They match text whose
// references are masked.
var (
	// makeAssignment sets a variable. A colon that no "=" follows makes a rule.
	makeAssignment = regexp.MustCompile(`^\s*(?:(?:override|export|unexport|private)\s+)*[^\s:=#;]+\s*(?::{1,3}|[?+!])?=`)

	// makeDirective is a word of Make itself. With a colon behind it, it is a target.
	makeDirective = regexp.MustCompile(`^\s*(?:ifeq|ifneq|ifdef|ifndef|else|endif|[-s]?include|-?load|vpath|export|unexport|undefine)` +
		`(?:\s+[^\s:]|\s*$)`)

	defineStart = regexp.MustCompile(`^ *(?:(?:override|export|unexport|private)\s+)*define\s+[^\s:=+?!#]`)
	// Inside a define only the bare word opens another one.
	defineNested = regexp.MustCompile(`^ *define(?:\s|$)`)
	defineEnd    = regexp.MustCompile(`^ *endef(?:[\s#]|$)`)
)

// readMake is read for a Makefile. A recipe and the body of a define are read as shell,
// and every other line by the rules of Make.
func (r *shellReader) readMake(line string) []reading {
	continues := r.isContinued
	// Of two backslashes the first one escapes the second.
	r.isContinued = (len(line)-len(strings.TrimRight(line, "\\")))%2 == 1

	if r.defines > 0 && !continues {
		switch {
		case defineNested.MatchString(line):
			r.defines++
		case defineEnd.MatchString(line):
			r.defines--
		}
		if r.defines == 0 {
			return r.readOutsideRecipe(line, false)
		}
	}
	// A line with a tab that continues a line of Make is no recipe.
	r.inBlock = strings.HasPrefix(line, "\t") && !continues || r.inBlock && continues
	if !r.inBlock && r.defines == 0 {
		return r.readOutsideRecipe(line, continues)
	}

	if continues { // Make takes one tab of a continued line away
		line = strings.TrimPrefix(line, "\t")
	} else {
		line = withoutRecipePrefixes(line)
	}
	parts := r.readText(line, true)
	// The lines of a define can be one script or a recipe, where no quote goes over a
	// line end. Which one is not known here, so both are read.
	if r.defines > 0 && !continues {
		byItself := r.readLine(line)
		byItself.comment = ""
		parts = append(parts, byItself)
	}
	return parts
}

// readOutsideRecipe reads a line by the rules of Make: a "#" starts a comment
// wherever it stands, also between quotes. A comment that ends in a backslash goes on
// in the next line, so the lines that are joined are read as one.
func (r *shellReader) readOutsideRecipe(line string, continues bool) []reading {
	r.closeShell()
	r.inBlock = false
	if !continues {
		r.makeText = ""
	}
	start := len(r.makeText)
	whole := r.makeText + line
	r.makeText = ""
	if r.isContinued {
		r.makeText = whole[:len(whole)-1] + " "
	}

	masked := maskReferences(whole)
	if !continues && defineStart.MatchString(masked) {
		r.defines = 1
	}
	end := makeCodeEnd(masked)
	code := whole[min(start, end):end]
	if end == len(whole) || whole[end] == '#' {
		return []reading{{command: code, comment: whole[max(start, end):]}}
	}
	// Behind the ";" of a rule is a recipe, which the next lines can carry on.
	r.inBlock = true
	recipe := strings.TrimLeft(whole[end+1:], "\t @-+")
	return append([]reading{{command: code}}, r.readText(recipe, true)...)
}

// makeCodeEnd returns where the comment of a line starts, or, in a line that can be a
// rule, the ";" before its recipe. Without either it is the length of the line. masked
// is the line from maskReferences.
//
// A "\;" counts as well: Make reads such a line twice, and splits it the second time.
func makeCodeEnd(masked string) int {
	isRule := !makeAssignment.MatchString(masked) && !makeDirective.MatchString(masked)
	isEscaped := false
	for i := range len(masked) {
		switch c := masked[i]; {
		case c == '\\':
			isEscaped = !isEscaped
			continue
		case c == '#' && !isEscaped, c == ';' && isRule:
			return i
		}
		isEscaped = false
	}
	return len(masked)
}

// maskReferences returns a line of a Makefile, at the same length, with a plain
// character for each one of "$x", "$(...)" and "${...}". GNU Make since 4.3 takes a "#"
// in there as text. A reference that the line does not close goes to its end.
func maskReferences(line string) string {
	masked := []byte(line)
	for i := 0; i < len(line); i++ {
		if line[i] != '$' {
			continue
		}
		end := referenceEnd(line, i)
		for ; i < end; i++ {
			masked[i] = 'x'
		}
		i-- // the loop steps over the last character
	}
	return string(masked)
}

// referenceEnd returns where the reference ends that starts with the "$" at start.
func referenceEnd(line string, start int) int {
	open := start + 1
	if open >= len(line) {
		return len(line)
	}
	var closing byte
	switch line[open] {
	case '(':
		closing = ')'
	case '{':
		closing = '}'
	default:
		return open + 1
	}
	depth := 0
	for i := open; i < len(line); i++ {
		switch line[i] { // Make counts the one kind of bracket only
		case line[open]:
			depth++
		case closing:
			if depth--; depth == 0 {
				return i + 1
			}
		}
	}
	return len(line)
}

// blockScalar is the end of a YAML line that opens a block scalar.
var blockScalar = regexp.MustCompile(`\s[|>][-+1-9]{0,2}\s*$`)

// shellText returns a line of a script or of YAML without the indent of its block, and
// whether a quote can be open across it: in a script always, in YAML within one block
// scalar.
func (r *shellReader) shellText(line string) (text string, isShell bool) {
	switch {
	case hasExt(r.rel, ".sh"):
		return line, true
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
	r.inBlock, r.indent, r.parent = blockScalar.MatchString(stripLineComment(line)), -1, indent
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

// swallowsExit reports whether code has one of the failOpenPatterns.
func swallowsExit(code string) bool {
	return slices.ContainsFunc(failOpenPatterns, func(pattern string) bool { return strings.Contains(code, pattern) })
}

// hereDocument is the operator of a here-document and the word that ends it.
var hereDocument = regexp.MustCompile(`^<<(-?)[ \t]*(?:\\?([A-Za-z_][\w.-]*)|'([^']+)'|"([^"]+)")`)

// openDocument is a here-document whose end is still to come.
type openDocument struct {
	// end is the word that ends it, alone on a line.
	end string
	// dropsTabs: the operator is "<<-", so tabs can stand before the end.
	dropsTabs bool
	// isLiteral: the end is quoted, so the shell runs no substitution in the body.
	isLiteral bool
	// command is what reads the document, or nil when that is not known.
	command *shellCommand
	// inner is what the substitution that is open in the body leaves open, or nil.
	inner *shellState
}

// backquoted matches the text in front of the "`" that ends a substitution.
var backquoted = regexp.MustCompile("(?s)^(?:[^`\\\\]|\\\\.?)*")

// runs returns the text of the substitutions on a line of the body. Outside them the body
// has no quotes and no comments. A substitution that cannot be followed counts up to its
// "`", or as "$( )" up to the end of the document.
func (d *openDocument) runs(line string, isMake bool) string {
	if d.isLiteral {
		return ""
	}
	var command strings.Builder
	for at := 0; at < len(line); {
		inner := d.inner
		if inner == nil {
			at = d.readBody(line, at, isMake)
			continue
		}
		rest := line[at:]
		if !inner.endsWithFirst {
			rest = backquoted.FindString(rest)
		}
		part := rest
		if !inner.isLost {
			part = stripShellComment(rest, inner)
			inner.isLost = inner.isLost || len(inner.documents) > 0
		}
		command.WriteString(part + "\n")
		switch {
		case !inner.endsWithFirst:
			at += len(rest) + 1
			if at <= len(line) {
				d.inner = nil
			}
		case len(inner.open) == 0:
			at += len(part)
			d.inner = nil
		default:
			at = len(line)
		}
	}
	return command.String()
}

// readBody reads what stands at a place in the body outside a substitution, and returns
// where the text goes on.
func (d *openDocument) readBody(line string, at int, isMake bool) int {
	state := &shellState{isMake: isMake}
	switch line[at] {
	case '\\':
		return state.escapedEnd(line, at)
	case '`':
		d.inner = state
	case '$':
		end := state.readDollar(line, at)
		if len(state.open) > 0 {
			state.endsWithFirst = true
			d.inner = state
		}
		return end
	}
	return at + 1
}

// flagInSubstitution is the flag in a command that the shell runs for a document.
var flagInSubstitution = regexp.MustCompile("(?i)(?:\\$\\(|`)[^)`]*" + privilegedFlag)

// passages returns the passages of a line of the body, or none when it is not known what
// reads it.
func (d openDocument) passages(text string) []passage {
	if d.command == nil || !d.isLiteral && flagInSubstitution.MatchString(text) {
		return nil
	}
	return []passage{{text: text, command: d.command, isDocument: true}}
}

// isEndedBy reports whether a line of the body is the end of the document.
func (d openDocument) isEndedBy(line string) bool {
	if d.dropsTabs {
		line = strings.TrimLeft(line, "\t")
	}
	return line == d.end
}

// These are what shellState.open can have besides the two quotes.
const (
	substitution = '$' // "$( )", and "<( )" and ">( )"
	arithmetic   = '+' // "$(( ))"
	subshell     = '(' // any other "( )" in a substitution
	group        = '-' // "( )" in arithmetic
	expansion    = '{' // "${ }" in a substitution
)

// shellState is what a line of shell text leaves open for the next one.
type shellState struct {
	// open has the quotes and brackets that are open, the outer one first. Brackets are
	// followed only from a substitution on, so the first one is a quote or a substitution.
	open []byte
	// inWord: the line ends within an unquoted word, which the next one carries on.
	inWord bool
	// documents has the here-documents whose end is still to come.
	documents []openDocument
	// reference has the text of a reference of Make that goes on in the next line.
	reference string
	// isLost: what is open is no longer known.
	isLost bool
	// isMake: the text is a recipe, where "$$" stands for "$", and "$(x)" is Make's own.
	isMake bool
	// isPlain: the text is a line by itself that need not be shell, as in YAML, whose
	// double quote is no quote of the shell. A substitution in it is followed only to see
	// where it ends.
	isPlain bool
	// endsWithFirst: the text starts in a substitution and ends where that one does.
	endsWithFirst bool
}

// top returns what was opened last, or 0.
func (s *shellState) top() byte {
	if len(s.open) == 0 {
		return 0
	}
	return s.open[len(s.open)-1]
}

func (s *shellState) push(opened byte) { s.open = append(s.open, opened) }

func (s *shellState) pop() { s.open = s.open[:len(s.open)-1] }

// inSubstitution reports whether the text is inside a substitution, quoted or not.
func (s *shellState) inSubstitution() bool {
	return len(s.open) > 1 || len(s.open) == 1 && s.open[0] != '\'' && s.open[0] != '"'
}

// isCode reports whether a command, and so a comment, can stand here.
func (s *shellState) isCode() bool {
	top := s.top()
	return top == 0 || top == substitution || top == subshell
}

// stripLineComment is stripShellComment for a line by itself.
func stripLineComment(line string) string {
	return stripShellComment(line, &shellState{isPlain: true})
}

// stripShellComment returns the part of a line that is executed: everything
// before a "#" that starts a word outside quotes, or before the text behind the end that
// endsWithFirst sets. Any other "#", as in "$#",
// "${#list[@]}" or a quoted string, is part of the command. state is what is open where
// the line starts, and is changed to what is open where it ends.
func stripShellComment(line string, state *shellState) string {
	start := state.endReference(line)
	wordStart := !state.inWord && start == 0
	state.inWord = false
	for i := start; i < len(line); i++ {
		if state.losesTrack(line, i, wordStart) {
			state.isLost = true
			return line
		}
		c, top := line[i], state.top()
		if c == '<' && state.startsDocument(line[:i]) {
			if word := hereDocument.FindStringSubmatch(line[i:]); word != nil {
				state.documents = append(state.documents, openDocument{
					end: word[2] + word[3] + word[4], dropsTabs: word[1] != "",
					isLiteral: word[2] == "" || strings.Contains(word[0], `\`),
				})
			}
		}
		switch {
		case c == '\\' && top != '\'':
			if i == len(line)-1 { // it joins the next line to this one
				state.inWord = state.isCode() && !wordStart
				return line
			}
			i = state.escapedEnd(line, i) - 1
			wordStart = false
			continue
		case c == '#' && wordStart && state.isCode():
			return line[:i]
		case c == '$':
			if end := state.readDollar(line, i); end > i {
				i = end - 1
				wordStart = line[i] == '('
				continue
			}
		case c == '(' && state.startsProcess(line[:i]):
			state.push(substitution)
		default:
			state.readMark(c)
		}
		if top == arithmetic && c == ')' {
			i++ // the second one of "))"
		}
		if state.endsWithFirst && len(state.open) == 0 {
			return line[:i+1]
		}
		wordStart = state.isCode() && strings.IndexByte(" \t;&|()<>", c) >= 0 &&
			(c != ')' || !state.carriesOn(line[:i], top))
	}
	return line
}

// escapedEnd returns where the character ends that the backslash at start escapes. A
// reference of Make is read as one, because the backslash escapes what Make puts there.
func (s *shellState) escapedEnd(line string, start int) int {
	rest := line[start+1:]
	switch {
	case !s.isMake || !strings.HasPrefix(rest, "$"):
		return start + 2
	case strings.HasPrefix(rest, "$$"):
		return start + 3
	}
	return start + 1
}

// startsProcess reports whether a "(" behind before starts a process substitution.
func (s *shellState) startsProcess(before string) bool {
	return !s.isPlain && s.isCode() && (strings.HasSuffix(before, "<") || strings.HasSuffix(before, ">"))
}

// substitutionStart is what starts a substitution.
var substitutionStart = regexp.MustCompile(`[$<>]\(`)

// carriesOn reports whether the word goes on behind a ")", as in "$(a)#b": it ends a
// substitution, and no subshell. before is the text in front of it, and closed is what was
// open there. What is not clear carries the word on.
func (s *shellState) carriesOn(before string, closed byte) bool {
	if !s.isPlain {
		return closed == substitution || closed == arithmetic
	}
	return slices.ContainsFunc(substitutionStart.FindAllStringIndex(before, -1), func(start []int) bool {
		inner := shellState{}
		stripShellComment(before[start[0]:], &inner)
		return inner.isLost || len(inner.open) == 1 && inner.open[0] == substitution
	})
}

// readMark opens or closes what the quote or bracket c stands for.
func (s *shellState) readMark(c byte) {
	top := s.top()
	switch {
	case (c == '\'' || c == '"') && c == top:
		s.pop()
	case c == '\'' && top != '"', c == '"' && top != '\'':
		s.push(c)
	case !s.inSubstitution() || top == '\'' || top == '"':
	case top == expansion:
		if c == '}' {
			s.pop()
		}
	case c == ')':
		s.pop()
	case c == '(' && (top == arithmetic || top == group):
		s.push(group)
	case c == '(':
		s.push(subshell)
	}
}

// readDollar reads what the "$" at start begins outside single quotes, and returns where
// the text goes on. It returns start for a "$" that is like any other character.
func (s *shellState) readDollar(line string, start int) int {
	if s.isPlain || len(s.open) == 1 && s.open[0] == '\'' {
		return start
	}
	dollar, rest := "$", line[start:]
	if s.isMake {
		dollar = "$$"
	}
	next := start + len(dollar)
	switch {
	case !strings.HasPrefix(rest, dollar):
		if s.top() == '"' && !s.inSubstitution() {
			return start
		}
		// The shell does not see the text of a reference.
		end := referenceEnd(line, start)
		if end == len(line) && strings.HasSuffix(line, `\`) {
			s.reference = line[start:]
		}
		return end
	case s.top() == '\'':
	case strings.HasPrefix(rest, dollar+dollar): // the number of the process
		return next + len(dollar)
	case strings.HasPrefix(rest, dollar+"(("):
		s.push(arithmetic)
		return next + 2
	case strings.HasPrefix(rest, dollar+"("):
		s.push(substitution)
		return next + 1
	case strings.HasPrefix(rest, dollar+"{") && s.inSubstitution():
		s.push(expansion)
		return next + 1
	}
	return next
}

// endReference returns where the text goes on behind the reference of Make that the last
// line left open, or 0 when there is none.
func (s *shellState) endReference(line string) int {
	if s.reference == "" {
		return 0
	}
	whole, behind := s.reference+line, len(s.reference)
	s.reference = ""
	end := referenceEnd(whole, 0)
	if end == len(whole) && strings.HasSuffix(whole, `\`) {
		s.reference = whole
	}
	return end - behind
}

// losesTrack reports whether the text from at on, inside a substitution, is something
// that can move its end in a way that is not followed here.
func (s *shellState) losesTrack(line string, at int, wordStart bool) bool {
	if !s.inSubstitution() {
		return false
	}
	top, before, rest := s.top(), line[:at], line[at:]
	inQuote := top == '\'' || top == '"'
	switch line[at] {
	case '`':
		return top != '\''
	case '\'':
		if top == '\'' { // in $' ' the backslash escapes the quote
			start := strings.LastIndexByte(before, '\'')
			return strings.HasSuffix(before, `\`) && (start < 0 || strings.HasSuffix(before[:start], "$"))
		}
		return top == expansion && s.open[len(s.open)-2] == '"' // a character, as in "${a:-it's}"
	case '\\': // "\$(x)" in a recipe escapes the text that Make puts there
		return s.isMake && strings.HasPrefix(rest, `\$`) && !strings.HasPrefix(rest, `\$$`)
	case 'c': // the word may be no keyword, which is not looked at
		return wordStart && !inQuote && top != expansion && caseWord.MatchString(rest)
	case '#': // "$((" that starts a subshell, or a pattern as in "!(a)#b"
		return wordStart && (top == arithmetic || top == group || s.isCode() && strings.HasSuffix(before, ")"))
	case ')': // "$((" that starts a subshell
		return top == arithmetic && !strings.HasPrefix(rest, "))")
	case '<':
		return s.isCode() && strings.HasPrefix(rest, "<<") && !strings.HasPrefix(rest, "<<<") &&
			!strings.HasSuffix(before, "<") && (!s.startsDocument(before) || !hereDocument.MatchString(rest))
	}
	return false
}

// caseWord is the keyword that starts a "case".
var caseWord = regexp.MustCompile(`^case(?:[\s\\]|$)`)

// startsDocument reports whether "<<" after before can start a here-document: it
// is no here-string and no shift, and a command stands there.
func (s *shellState) startsDocument(before string) bool {
	if strings.HasSuffix(before, "<") || strings.Contains(before, "((") {
		return false
	}
	return s.isCode() || s.top() == '"' && !s.inSubstitution() && strings.Contains(before, "`")
}
