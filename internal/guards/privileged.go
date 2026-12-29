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
	"strings"
)

// privilegedFlag is the thing no document, comment or script may recommend.
const privilegedFlag = "--privileged"

// These recognize a warning that applies to the flag. They match lower-case
// text without quotes or emphasis, split at the flag: "before" patterns end
// where the flag starts and "after" patterns begin where it ends.
var (
	// clauseBreak ends the reach of a negation that precedes the flag.
	clauseBreak = regexp.MustCompile(`[.!?;:,—]\s|\s(?:but|and|then|unless|until)\s`)

	// prohibitedBefore is "do not use", "never" or "no", up to the flag.
	prohibitedBefore = regexp.MustCompile(`\b(?:(?:do not|dont|never|(?:must|should) not)\s+(?:ever\s+)?` +
		`(?:(?:use|run|start|pass|add|set|grant|give|enable|recommend|suggest|offer)\s+(?:\S+\s+){0,6})?|no\s+)$`)

	// rejectedBefore is the flag named as the choice not to make.
	rejectedBefore = regexp.MustCompile(`\b(?:(?:avoid|without|instead of|rather than)\s+` +
		`(?:(?:using|running|passing|adding|granting|the|a|it|container|with)\s+){0,4}|prefer\s.*\s(?:over|to)\s+)$`)

	// negation turns rejectedBefore round: "does not start without" needs the flag.
	negation = regexp.MustCompile(`\b(?:no|not|never|cannot|cant|dont|doesnt|wont|fails?|breaks?|broken|impossible)\b`)

	// leadsClause is what may stand in a clause before a "without" that begins it: a
	// mark of an item or a cell, or a conjunction.
	leadsClause = regexp.MustCompile(`(?:^|\||\b(?:because|since|as|that|so|and|but|then))[\s(+-]*(?:\d+\)\s+)?$`)

	// sentenceEnd ends the text that a leading "without" is read with.
	sentenceEnd = regexp.MustCompile(`[.!?](?:\s|$)`)

	// failureBehind is what goes wrong without the flag, and so a need for it.
	failureBehind = regexp.MustCompile(`\b(?:(?:will|would|does|do|did|can|could) not|cannot|cant|wont|doesnt|dont|` +
		`fail(?:s|ed)?|breaks?|broken|denied|refused|impossible|unable|(?:is|are) not (?:possible|permitted|allowed))\b`)

	// noFailure is what failureBehind must not take for one: "does not fail", and "does
	// not get every capability", which only says that a grant is bounded.
	noFailure = regexp.MustCompile(`\b(?:(?:nothing|never|no\s+\S+|(?:will|does|do|can) not|cannot|cant|wont|doesnt|dont)\s+` +
		`(?:fails?|breaks?)|(?:(?:will|does|do) not|wont|doesnt|dont)\s+` +
		`(?:(?:get|have|receive|gain)\s+(?:every|all)|need|require))\b`)

	// nothingOffersBefore is "no document that offers", whose list may hold commas.
	nothingOffersBefore = regexp.MustCompile(`\bno\s[^.!?;:]*\sthat\s+(?:offers|recommends|suggests)\s+$`)

	// warningAfter is a statement about the flag that follows it.
	warningAfter = regexp.MustCompile(`^\s+(?:(?:is|are)\s+(?:not|never)\s+(?:(?:the|a|an)\s+)?` +
		`(?:fix|remedy|solution|answer|needed|required|used|allowed|recommended)\b|appears\s+nowhere\b)`)

	// refusedAfter is "do not use it" in the sentence that the flag stands in.
	refusedAfter = regexp.MustCompile(`^[^.!?]*?\b(?:do not|dont|never)\s+use\s+(?:it|this)\b`)

	// clauseStart is the end of a text after which the flag begins a clause.
	clauseStart = regexp.MustCompile(`(?:^|[.!?;:,(—]|\s(?:because|since|as))\s*$`)

	// harmAfter is what the flag does, stated as a reason not to use it.
	harmAfter = regexp.MustCompile(`^\s+(?:(?:grants|gives|exposes)\s+(?:every|all)|disables\b|removes\b|` +
		`bypasses\b|is\s+(?:dangerous|unsafe|insecure|unbounded|too\s+(?:broad|much))\b)`)

	// unquote drops the marks that may stand around or inside a phrase.
	unquote = strings.NewReplacer("`", "", "*", "", "\"", "", "'", "", "’", "")
)

// PrivilegedAsRemedy refuses any documentation, comment or script that offers
// --privileged as a fix.
//
// # The rule
//
// --privileged is not "CAP_SYS_ADMIN plus a bit". It grants every capability,
// disables the seccomp profile AND the LSM confinement wholesale, and exposes
// every host device — so it replaces a bounded grant with an unbounded one. It
// is also the first thing an operator reaches for when a container cannot do
// something, which is exactly why nothing here may encourage it.
//
// pkg/preflight already enforces this over its own remedy table. That test can
// only see the strings that table holds; this sees the whole tree, which is
// where a README, a comment or a CI workflow would put it.
//
// # What it examines, and the limit that leaves
//
// OPERATOR-FACING material only: documentation, shell scripts, CI YAML and the
// Makefile. Those are where a recommendation reaches somebody who will act on
// it, and where it does damage.
//
// Go source is deliberately NOT examined, comments included, and that is a
// stated limit rather than an oversight. Scanning Go source gives
// false positives on this tree: engineering prose EXPLAINING why the flag is
// refused, and a test asserting the rule —
//
//	if strings.Contains(remedy, "--privileged") {
//
// Tuning the warning markers until those pass would shape the rule to the
// tree it was written against, which is how a scanner ends up matching
// today's phrasing rather than tomorrow's mistake. Narrowing the scope to
// operator-facing files is the honest version of the same guard.
//
// What that leaves uncovered: a Go comment could recommend the flag and this
// would not see it. The remedy strings an operator ACTUALLY reads are covered
// exhaustively by pkg/preflight's own TestNoRemedyEverRecommendsPrivileged, so
// the gap is engineering prose, which no operator acts on.
func PrivilegedAsRemedy() Scanner {
	return Scanner{
		Name: "privileged-is-never-a-remedy",
		What: "--privileged grants everything and disables seccomp and the LSM; nothing may offer it as a fix",
		Scan: func(root string) (Result, error) {
			return scanFiles(root, func(rel string) bool {
				return hasExt(rel, ".md") || isShellBearing(rel)
			}, scanTextForPrivileged)
		},
	}
}

// privilegedFinding builds the finding, with what an engineer should do about it.
func privilegedFinding(rel string, line int) Finding {
	return Finding{
		File: rel, Line: line,
		Message: "this mentions " + privilegedFlag + " without warning against it. It grants EVERY capability, " +
			"disables the seccomp profile and the LSM confinement wholesale, and exposes every host device, so it " +
			"is never the fix for a container that cannot do something — name the specific capability, device or " +
			"profile change instead. If this really is a warning, phrase it as one (\"Do NOT use " +
			privilegedFlag + "…\").",
	}
}

// mentionsWithoutWarning reports whether a line offers the flag at least once
// rather than warning against it. previous is the text the line continues, if any.
//
// Each mention is judged by the text on both sides of it, so a warning excuses
// its own mention only. A sentence that names the flag twice, as in "do not use
// X; X is dangerous", is one warning: the mention that only states the harm needs
// no second one. "X is required" states no harm and is an offer.
//
// next is the text that carries the line on, if any. It is read only for what fails
// without the flag; see needBehind.
func mentionsWithoutWarning(previous, text, next string) bool {
	if !strings.Contains(text, privilegedFlag) {
		return false
	}
	parts := strings.Split(normalizeProse(text), privilegedFlag)
	parts[0] = normalizeProse(previous) + " " + parts[0]

	warned, unexplained := false, false
	for i, after := range parts[1:] {
		before, behind := parts[i], after
		if i == len(parts)-2 {
			carriedOn, _, _ := strings.Cut(normalizeProse(next), privilegedFlag)
			behind += " " + carriedOn
		}
		switch {
		case warnsBefore(before, behind) || warnsAfter(before, after):
			warned = true
		case !clauseStart.MatchString(before) || !harmAfter.MatchString(after):
			return true
		default:
			unexplained = true
		}
	}
	return unexplained && !warned
}

// normalizeProse puts a line in the form the warning patterns match.
func normalizeProse(text string) string {
	return unquote.Replace(strings.ToLower(strings.TrimLeft(text, " \t#>")))
}

// warnsBefore reports whether the text that leads up to the flag refuses it. behind is
// the text that follows the flag.
func warnsBefore(before, behind string) bool {
	if nothingOffersBefore.MatchString(before) {
		return true
	}
	clause := before
	if breaks := clauseBreak.FindAllStringIndex(before, -1); len(breaks) > 0 {
		clause = before[breaks[len(breaks)-1][1]:]
	}
	if rejected := rejectedBefore.FindStringIndex(clause); rejected != nil {
		lead := clause[:rejected[0]]
		if strings.HasPrefix(clause[rejected[0]:], "without") && leadsClause.MatchString(lead) && needBehind(behind) {
			return false
		}
		return !negation.MatchString(lead)
	}
	return prohibitedBefore.MatchString(clause)
}

// needBehind reports whether the sentence that a leading "without" begins says that
// something fails, as in "without X, the mount fails". That tells the reader to use the
// flag. The sentence is read to the end of the line after the flag's, and no further.
func needBehind(behind string) bool {
	if end := sentenceEnd.FindStringIndex(behind); end != nil {
		behind = behind[:end[0]]
	}
	return failureBehind.MatchString(noFailure.ReplaceAllString(behind, ""))
}

// warnsAfter reports whether the text behind the flag refuses it. "Do not use it" in
// a later clause can limit an offer, as in "use X for this, but do not use it for
// that". There it counts only behind a harm that the flag itself is said to do.
func warnsAfter(before, after string) bool {
	if warningAfter.MatchString(after) {
		return true
	}
	refused := refusedAfter.FindStringIndex(after)
	if refused == nil {
		return false
	}
	if !clauseBreak.MatchString(after[:refused[1]]) {
		return true
	}
	return clauseStart.MatchString(before) && harmAfter.MatchString(after)
}

// These recognize where a block starts, so that a warning does not reach past
// it. A heading or a table row is a block by itself. A list item is not: the
// lines after its first one can carry it on.
var (
	wholeBlock = regexp.MustCompile(`^(?:#{1,6}(?:\s|$)|\|)`)
	itemStart  = regexp.MustCompile(`^(?:[-*+]|\d+[.)])(?:\s|$)`)
)

// continuedText returns previous when line carries on its prose: both are
// comments, or both are document text, and no new block starts between them. A
// comment above a command is neither.
func continuedText(rel, previous, line string) string {
	isComment := func(text string) bool { return strings.HasPrefix(strings.TrimSpace(text), "#") }
	isDocument := hasExt(rel, ".md")
	if isComment(previous) != isComment(line) || !isComment(line) && !isDocument {
		return ""
	}
	content := func(text string) string {
		if isDocument {
			return strings.TrimLeft(text, " \t>") // a "#" is a heading here
		}
		return strings.TrimLeft(strings.TrimLeft(strings.TrimSpace(text), "#"), " \t>")
	}
	before, after := content(previous), content(line)
	if wholeBlock.MatchString(before) || wholeBlock.MatchString(after) || itemStart.MatchString(after) {
		return ""
	}
	return previous
}

// scanTextForPrivileged reads a documentation, shell or YAML file line by line.
func scanTextForPrivileged(root, rel string) ([]Finding, error) {
	var lines []string
	if err := scanLines(root, rel, func(_ int, _, line string) { lines = append(lines, line) }); err != nil {
		return nil, err
	}
	var findings []Finding
	for i, line := range lines {
		previous, next := "", ""
		if i > 0 {
			previous = continuedText(rel, lines[i-1], line)
		}
		if i+1 < len(lines) && continuedText(rel, line, lines[i+1]) != "" {
			next = lines[i+1]
		}
		if mentionsWithoutWarning(previous, line, next) {
			findings = append(findings, privilegedFinding(rel, i+1))
		}
	}
	return findings, nil
}
