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
	"os"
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

	// nothingOffersBefore is "no document that offers", whose list may hold commas.
	nothingOffersBefore = regexp.MustCompile(`\bno\s[^.!?;:]*\sthat\s+(?:offers|recommends|suggests)\s+$`)

	// warningAfter is a statement about the flag that follows it.
	warningAfter = regexp.MustCompile(`^\s+(?:(?:is|are)\s+(?:not|never)\s+(?:(?:the|a|an)\s+)?` +
		`(?:fix|remedy|solution|answer|needed|required|used|allowed|recommended)\b|appears\s+nowhere\b)` +
		`|^[^.!?]*\b(?:do not|dont|never)\s+use\s+(?:it|this)\b`)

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
			files, err := walk(root, func(rel string) bool {
				return hasExt(rel, ".md", ".sh", ".yml", ".yaml") ||
					rel == "Makefile" || strings.HasSuffix(rel, "/Makefile")
			})
			if err != nil {
				return Result{}, err
			}

			result := Result{Examined: files}
			for _, rel := range files {
				findings, scanErr := scanTextForPrivileged(root, rel)
				if scanErr != nil {
					return Result{}, scanErr
				}
				result.Findings = append(result.Findings, findings...)
			}
			return result, nil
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

// mentionsWithoutWarning reports whether a line offers the flag rather than
// warning against it. previous is the text the line continues, if any.
func mentionsWithoutWarning(previous, text string) bool {
	if !strings.Contains(text, privilegedFlag) {
		return false
	}
	parts := strings.Split(normalizeProse(text), privilegedFlag)
	before := normalizeProse(previous) + " " + parts[0]
	for i, after := range parts[1:] {
		if i > 0 {
			before = parts[i]
		}
		if warnsBefore(before) || warningAfter.MatchString(after) {
			return false
		}
	}
	return true
}

// normalizeProse puts a line in the form the warning patterns match.
func normalizeProse(text string) string {
	return unquote.Replace(strings.ToLower(strings.TrimLeft(text, " \t#>")))
}

// warnsBefore reports whether the text that leads up to the flag refuses it.
func warnsBefore(before string) bool {
	if nothingOffersBefore.MatchString(before) {
		return true
	}
	clause := before
	if breaks := clauseBreak.FindAllStringIndex(before, -1); len(breaks) > 0 {
		clause = before[breaks[len(breaks)-1][1]:]
	}
	if rejected := rejectedBefore.FindStringIndex(clause); rejected != nil {
		return !negation.MatchString(clause[:rejected[0]])
	}
	return prohibitedBefore.MatchString(clause)
}

// continuedText returns previous when line carries on its prose: both are
// comments, or both are document text. A comment above a command is neither.
func continuedText(rel, previous, line string) string {
	isComment := func(text string) bool { return strings.HasPrefix(strings.TrimSpace(text), "#") }
	switch {
	case isComment(previous) != isComment(line):
		return ""
	case isComment(line) || hasExt(rel, ".md"):
		return previous
	}
	return ""
}

// scanTextForPrivileged reads a documentation, shell or YAML file line by line.
func scanTextForPrivileged(root, rel string) ([]Finding, error) {
	// #nosec G304 -- rel comes from walk over the repository tree.
	handle, err := os.Open(filepathJoin(root, rel))
	if err != nil {
		return nil, err
	}
	defer func() { _ = handle.Close() }()

	var (
		findings []Finding
		previous string
		number   int
	)
	scanner := bufio.NewScanner(handle)
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for scanner.Scan() {
		number++
		line := scanner.Text()
		if mentionsWithoutWarning(continuedText(rel, previous, line), line) {
			findings = append(findings, privilegedFinding(rel, number))
		}
		previous = line
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	return findings, nil
}
