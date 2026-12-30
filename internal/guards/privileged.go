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
	"regexp"
	"slices"
	"strings"
)

// privilegedFlag is the thing no document, comment or script may recommend.
const privilegedFlag = "--privileged"

// These are parts of the patterns that find a sentence which takes its warning back.
const (
	theFlag     = `(?:it|(?:this|the|that)\s+(?:flag|option|switch))`
	instruction = `(?:(?:uses?|pass|adds?|sets?|enables?|keeps?|apply)|runs?\s+(?:\S+\s+)?with)\s+` + theFlag
	demand      = `(?:` + instruction + `|(?:needs?|requires?|needing|requiring|demands?|(?:rely|relies|depends?)\s+on|` +
		`calls?\s+for|needs?\s+for|works?\s+only\s+with)\s+(?:(?:to\s+\w+|using|passing|adding|setting)\s+)?` + theFlag + `)`
	turnWord = `\b(?:but|and|though|although|yet|while|whereas|only)\b`
	turn     = `(?:[,;:(—]|` + turnWord + `)`
	adverbs  = `(?:(?:still|also|always|sometimes|only|then|again|indeed|actually|usually|now)\s+){0,2}`
	being    = `(?:is|becomes|remains|(?:must|should|may|can|could|might|will|would|has\s+to|needs\s+to)\s+be)\s+`
	wanted   = `(?:required|needed|necessary|mandatory|essential|unavoidable|used|passed|set|allowed|permitted|recommended|` +
		`acceptable|fine|ok|(?:the|a|an)\s+(?:only\s+)?(?:fix|remedy|solution|answer|way))`
)

// These are parts of the patterns that find a prohibition in front of the flag.
const (
	prohibition = `\b(?:do not|dont|never|(?:must|should) not)`
	offering    = `(?:use|run|start|pass|add|set|grant|give|enable|recommend|suggest|offer)\s+(?:\S+\s+){0,6}`
)

// These take something out of a refusal. An exception can stand on both sides of the
// flag. The rest of exclusion counts in front of it only, where it makes "do not use
// anything short of X" ask for the flag.
const (
	exception = `(?:except(?:ing)?|other\s+than|apart\s+from|aside\s+from|save\s+for|with\s+the\s+exception\s+of)`
	exclusion = `(?:` + exception + `|besides|save|short\s+of|(?:less|rather)\s+than|instead\s+of|without)`
)

// These are parts of the pattern that finds a condition in front of the flag. A comma ends
// the condition, unless a second one or an aside such as "on this host" follows it.
const (
	sameClause = `(?:[^;:,—]|[;:,—]\S)*`
	conditions = `\b(?:if|when|whenever|where|unless|(?:as|so)\s+long\s+as|because|since)\b`
	inReach    = sameClause + `(?:,\s+(?:(?:and|or)\s` + sameClause + `|` +
		`(?:on|in|at|for|under|during|with)\s` + sameClause + `,\s` + sameClause + `))*`
)

// These recognize a warning that applies to the flag. They match lower-case
// text without quotes or emphasis, split at the flag: "before" patterns end
// where the flag starts and "after" patterns begin where it ends.
var (
	// clauseBreak ends the reach of a negation that precedes the flag.
	clauseBreak = regexp.MustCompile(`[.!?;:,—]\s|\s(?:but|and|then|unless|until)\s`)

	// prohibitedBefore is "do not use", "never" or "no", up to the flag.
	prohibitedBefore = regexp.MustCompile(`(?:` + prohibition + `\s+(?:ever\s+)?(?:` + offering + `)?|\bno\s+)$`)

	// aside is "on any node" in "do not ever, on any node, use", whose commas do not
	// end the reach of the prohibition.
	aside = regexp.MustCompile(prohibition + `(?:\s+ever)?(,\s+(?:on|in|at|for|under|during)\s[^.!?;:,—]*,)\s+` + offering + `$`)

	// condition is what keeps an aside from being skipped: "if they do not, on old
	// nodes, use" is an instruction.
	condition = regexp.MustCompile(`\b(?:if|when|whenever|where|while)\b`)

	// These find an exclusion in the words that lead up to the flag. "But" also starts a
	// clause, as in "grant one, but X is not the fix", so by itself it counts only within
	// the words of a refusal, and elsewhere as "anything but".
	excludedWithin = regexp.MustCompile(`\b(?:` + exclusion + `|but)\s`)
	excludedBefore = regexp.MustCompile(`\b` + exclusion + `\s`)
	exceptedBefore = regexp.MustCompile(`\b` + exception + `\s`)
	allButBefore   = regexp.MustCompile(`\b(?:(?:any|every|no)(?:thing|\s+\S+)|all|none)\s+but\s+(?:(?:the|a|an)\s+)?$`)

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

	// conditionBefore is a condition that the flag stands in, with what is in front of it.
	conditionBefore = regexp.MustCompile(`^(.*)` + conditions + inReach + `$`)

	// notToDo is an instruction, which failureBehind must not take for a failure as in
	// "mounts do not work".
	notToDo = regexp.MustCompile(`(?:^[\s+-]*|[;:,(—]\s*(?:(?:so|then|please)\s+)?)(?:do not|dont)\s+\S+|` +
		`\b(?:do not|dont)\s+use\s+(?:it|this)\b`)

	// askedBefore and refusedWhole are the sentence "if a guide asks for X, do not use it".
	askedBefore = regexp.MustCompile(`\b(?:if|when|whenever|where)\s` + sameClause +
		`\b(?:(?:asks?|calls?)\s+for|offers?|recommends?|suggests?)\s+(?:the\s+)?$`)
	refusedWhole = regexp.MustCompile(`^,\s+(?:then\s+)?(?:do not|dont|never)\s+use\s+(?:it|this)\s*$`)

	// exceptionBehind limits a refusal, so that the flag is offered for the rest.
	exceptionBehind = regexp.MustCompile(`\b(?:` + exception + `|unless|until)\b|` + turn + `\s*only\s+(?:for|if|when|where|while|during|on|in|to)\b`)

	// noDemand is what demandBehind must not take for a demand: a refusal, a condition
	// that leads to a harm, as in "if you use it", and "pass it the device".
	noDemand = regexp.MustCompile(`\b(?:(?:not|never|nor|neither|cannot|cant|dont|doesnt|isnt|wont|shouldnt|mustnt|` +
		`nothing|nobody|none|no\s+\S+|(?:rather|other) than|instead of)\s+` +
		`(?:(?:ever|even|really|actually|strictly|longer|here|else|be|is|to|should|must|may|can|has|you|need)\s+){0,3}` +
		`(?:` + demand + `|` + wanted + `)|` +
		`(?:if|when|whenever|who|whoever|anyone who)\s+(?:(?:you|we|they|anyone|somebody|someone)\s+)?(?:do\s+)?` + instruction + `|` +
		`(?:if|when|whenever)\s+(?:it|this)\s+is\s+used|` +
		`pass\s+it\s+(?:the|a|an|one|cap_\S+))\b`)

	// demandBehind asks for the flag: "but is required", "writes require it", "pass it".
	// "But CAP_SYS_ADMIN is required" has a subject of its own and asks for another thing.
	demandBehind = regexp.MustCompile(`\b` + demand + `\b|` +
		`(?:` + turn + `\s*(?:(?:for|in|on|to|when|with|during)\s+(?:(?:the|a|an|all|any|some|every)\s+)?\S+\s+)?|` +
		`\b(?:it|this|which|flag|option)\s+)(?:` + adverbs + being + adverbs + wanted + `\b|(?:is|does)\s+(?:for|if|when)\b)|` +
		`\bits\s+` + adverbs + wanted + `\b|` +
		`(?:[;:(—]|` + turnWord + `)\s*` + adverbs + wanted + `\b|` +
		`\b(?:it|this)\s+is\s*(?:[,;:)]|$)`)

	// withoutIt names the flag as the thing whose absence is spoken of.
	withoutIt = regexp.MustCompile(`\bwithout\s+` + theFlag + `\b`)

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

// mentionsWithoutWarning returns the lines of a block that offer the flag at least once
// rather than warning against it, as indexes into the block.
//
// The lines are joined first, so where the text is wrapped does not change the answer.
// The patterns then judge by sentence.
//
// Each mention is judged by the text on both sides of it, so a warning excuses
// its own mention only. A sentence that names the flag twice, as in "do not use
// X; X is dangerous", is one warning: the mention that only states the harm needs
// no second one, whichever comes first. A warning in another sentence, earlier or
// later, does not excuse it: "never use X. X grants all that is needed" ends with an
// offer. "X is required" states no harm and is an offer. So is a warning that is the
// condition of a failure, as in "if X is not allowed, the mount fails".
func mentionsWithoutWarning(block []string) []int {
	var text strings.Builder
	var lineOf []int // the line of each mention
	for i, line := range block {
		prose := normalizeProse(line)
		for range strings.Count(prose, privilegedFlag) {
			lineOf = append(lineOf, i)
		}
		text.WriteString(" " + prose)
	}
	if len(lineOf) == 0 {
		return nil
	}
	joined := text.String()
	parts := strings.Split(joined, privilegedFlag)
	ends := sentenceEnd.FindAllStringIndex(joined, -1)

	var offers, unexplained []int
	warned := false
	start, at := 0, 0 // where the sentence and the mention begin in the joined text
	for i, line := range lineOf {
		before, behind := parts[i], parts[i+1]
		at += len(before)
		for len(ends) > 0 && ends[0][1] <= at {
			start, ends = ends[0][1], ends[1:]
		}
		end := len(joined)
		if len(ends) > 0 {
			end = ends[0][1] // with its mark, which isConditionOfFailure looks for
		}
		// A failure can be stated past the next mention, so this reads the whole sentence,
		// and no more, or the time would grow with the square of the mentions.
		isDemand := isConditionOfFailure(joined[start:at], joined[at+len(privilegedFlag):end])
		at += len(privilegedFlag)
		switch {
		case !isDemand && (warnsBefore(before, behind) || warnsAfter(before, behind)):
			warned = true
		case !clauseStart.MatchString(before) || !harmAfter.MatchString(behind) || takenBack(behind):
			offers = append(offers, line)
		default:
			unexplained = append(unexplained, line)
		}
		if i == len(lineOf)-1 || sentenceEnd.MatchString(behind) {
			if !warned {
				offers = append(offers, unexplained...)
			}
			unexplained, warned = nil, false
		}
	}
	slices.Sort(offers)
	return slices.Compact(offers)
}

// normalizeProse puts a line in the form the warning patterns match.
func normalizeProse(text string) string {
	return unquote.Replace(strings.ToLower(strings.TrimLeft(text, " \t#>")))
}

// warnsBefore reports whether the text that leads up to the flag refuses it. behind is
// the text that follows the flag, which can take the refusal back.
func warnsBefore(before, behind string) bool {
	if takenBack(behind) {
		return false
	}
	if list := nothingOffersBefore.FindString(before); list != "" && !excludedWithin.MatchString(list) {
		return true
	}
	clause := lastClause(before)
	if at := aside.FindStringSubmatchIndex(before); len(at) > 3 && !excludedWithin.MatchString(before[at[2]:at[3]]) {
		if joined := lastClause(before[:at[2]] + before[at[3]:]); !condition.MatchString(joined) {
			clause = joined
		}
	}
	if rejected := rejectedBefore.FindStringIndex(clause); rejected != nil {
		lead := clause[:rejected[0]]
		if strings.HasPrefix(clause[rejected[0]:], "without") && leadsClause.MatchString(lead) && needBehind(behind) {
			return false
		}
		// "Running without X is not allowed" refuses the absence of the flag.
		return !negation.MatchString(lead) && !exceptedBefore.MatchString(lead) && !warningAfter.MatchString(behind)
	}
	refusal := prohibitedBefore.FindString(clause)
	return refusal != "" && !excludedWithin.MatchString(refusal)
}

// isExcluded reports whether the clause that names the flag takes it out of what it
// says, as in "flags other than X are not allowed". A flag that begins a clause is not.
func isExcluded(before string) bool {
	return allButBefore.MatchString(before) ||
		!clauseStart.MatchString(before) && excludedBefore.MatchString(lastClause(before))
}

// lastClause returns the end of text that a negation in it can reach.
func lastClause(text string) string {
	if breaks := clauseBreak.FindAllStringIndex(text, -1); len(breaks) > 0 {
		return text[breaks[len(breaks)-1][1]:]
	}
	return text
}

// needBehind reports whether the sentence that a leading "without" begins says that
// something fails, as in "without X, the mount fails". That tells the reader to use the
// flag.
func needBehind(behind string) bool {
	return failureBehind.MatchString(noFailure.ReplaceAllString(restOfSentence(behind), ""))
}

// isConditionOfFailure reports whether the flag stands in the condition of a failure, as in
// "if X is not allowed, the mount fails" and "the mount fails if X is not allowed". What
// reads as a warning there tells the reader that the flag is needed. What is not clear
// counts as a failure. The texts need to reach to the ends of the sentence only.
func isConditionOfFailure(before, behind string) bool {
	lead := conditionBefore.FindStringSubmatch(lastSentence(before))
	if lead == nil {
		return false
	}
	// "Is not allowed" is the condition itself, and a failure only when it is said again.
	behind = behind[len(warningAfter.FindString(behind)):]
	return slices.ContainsFunc([]string{lead[1], restOfSentence(behind)}, func(text string) bool {
		return needBehind(notToDo.ReplaceAllString(text, "~"))
	})
}

// lastSentence returns the text behind the last sentence that ends in it.
func lastSentence(text string) string {
	if ends := sentenceEnd.FindAllStringIndex(text, -1); len(ends) > 0 {
		return text[ends[len(ends)-1][1]:]
	}
	return text
}

// restOfSentence returns text up to the end of its first sentence.
func restOfSentence(text string) string {
	if end := sentenceEnd.FindStringIndex(text); end != nil {
		return text[:end[0]]
	}
	return text
}

// takenBack reports whether the sentence goes on, behind its warning, to ask for the
// flag again, as in "X is not required for reads but is required for writes".
// What is not clear counts as asking.
func takenBack(behind string) bool {
	rest := restOfSentence(behind)
	if exceptionBehind.MatchString(rest) || withoutIt.MatchString(rest) && needBehind(rest) {
		return true
	}
	// The mark keeps "it is not needed for writes" from closing up to "it is for writes".
	return demandBehind.MatchString(noDemand.ReplaceAllString(rest, "~"))
}

// warnsAfter reports whether the text behind the flag refuses it. "Do not use it" in
// a later clause can limit an offer, as in "use X for this, but do not use it for
// that". There it counts only behind a harm that the flag itself is said to do, or where
// it is all that the sentence says to somebody who is asked for the flag.
func warnsAfter(before, behind string) bool {
	if isExcluded(before) {
		return false
	}
	if warning := warningAfter.FindStringIndex(behind); warning != nil {
		return !takenBack(behind[warning[1]:])
	}
	refused := refusedAfter.FindStringIndex(behind)
	if refused == nil {
		return false
	}
	if takenBack(behind[refused[1]:]) {
		return false
	}
	if !clauseBreak.MatchString(behind[:refused[1]]) {
		return true
	}
	return clauseStart.MatchString(before) && harmAfter.MatchString(behind) ||
		askedBefore.MatchString(lastSentence(before)) && refusedWhole.MatchString(restOfSentence(behind))
}

// These recognize where a block starts, so that a warning does not reach past
// it. A heading, a table row, a code fence, a rule or a line that is only markup is
// a block by itself. A list item is not: the lines after its first one can carry it on.
var (
	wholeBlock = regexp.MustCompile("^(?:#{1,6}(?:\\s|$)|\\||```|~~~|" +
		`(?:=+|-{2,}|\*{3,}|_{3,}|<!--(?:.*-->)?|-->|</?[a-zA-Z][^>:]*>)\s*$)`)
	itemStart = regexp.MustCompile(`^(?:[-*+]|\d+[.)])(?:\s|$)`)
)

// pageLine is a line of a file, with what a script makes of it.
type pageLine struct {
	text string
	// isScript: the line is not prose, but in a script, a workflow, a Makefile or a fence.
	isScript bool
	// parts has the readings of a line of a script.
	parts []reading
}

// isComment reports whether a line of a script has a comment only. A "#" is a heading in
// prose, where the answer only keeps it apart from other text.
func (l pageLine) isComment() bool { return strings.HasPrefix(strings.TrimSpace(l.text), "#") }

// runsFlag reports whether the shell runs the flag on a line that starts with a "#", as it
// does in a substitution in a here-document. No warning around it excuses that.
func (l pageLine) runsFlag() bool {
	return slices.ContainsFunc(l.parts, func(part reading) bool { return part.isRun && part.offers() })
}

// offers returns whether a line of a script offers the flag. The command and the comment
// are judged apart, so that "# never use it" does not excuse the command in front of it.
func (l pageLine) offers() bool { return slices.ContainsFunc(l.parts, reading.offers) }

// offers returns whether the reading offers the flag. In the command the place of the flag
// decides: what a program receives is an offer whatever stands around it, and only text
// that is printed is judged as prose.
func (p reading) offers() bool {
	isOffer := func(text string) bool { return len(mentionsWithoutWarning([]string{text})) > 0 }
	if p.isGuess {
		return isOffer(p.command)
	}
	count := func(text string) int { return strings.Count(normalizeProse(text), privilegedFlag) }
	printed := 0
	for _, passage := range p.passages {
		mentions := count(passage.text)
		if mentions > 0 && (!passage.isPrinted() || isOffer(passage.text)) {
			return true
		}
		printed += mentions
	}
	// A mention that is in no passage has no place that is known.
	return printed < count(p.command) || isOffer(p.comment)
}

// passage is the text that one command has on a line.
type passage struct {
	text    string
	command *shellCommand
	// isDocument: the text is the body of a here-document.
	isDocument bool
}

// isPrinted reports whether the text is printed, and no program receives it.
func (p passage) isPrinted() bool {
	isPrinted := p.command.prints
	if p.isDocument {
		isPrinted = p.command.copies
	}
	for command := p.command; command != nil; command = command.group {
		isPrinted = isPrinted && !command.isPassedOn
	}
	return isPrinted
}

// shellCommand is a command, or a group of commands such as "{ }" and "if fi".
type shellCommand struct {
	// prints: it prints its arguments. copies: it prints its here-document.
	prints, copies bool
	// isPassedOn: its output goes to another program or to a file, which can be a script.
	// That can stand behind the text, so it is asked for when the file has been read.
	isPassedOn bool
	// group is what the command stands in, or nil.
	group *shellCommand
	// closer is the word that ends a group, or empty when a ")" or a "`" does.
	closer string
}

// shellScope is a script, or what stands in "( )", "$( )" or "` `" in one.
type shellScope struct {
	// kind is subshell, substitution, '`', or 0 for the script itself.
	kind byte
	// quotes has the quotes and the "${" that are open, the outer one first.
	quotes []byte
	// command is the current one, and group the innermost one that is open.
	command, group *shellCommand
	// word is what is read of the current word, and isNamed that its command has its name.
	word    []byte
	isNamed bool
	// line is where the command got its last passage, and at the index of that.
	line, at int
}

// ansiQuote is a "$' '", where a backslash escapes the quote.
const ansiQuote = 'e'

func (s *shellScope) quote() byte {
	if len(s.quotes) == 0 {
		return 0
	}
	return s.quotes[len(s.quotes)-1]
}

func (s *shellScope) openQuote(quote byte) { s.quotes = append(s.quotes, quote) }

func (s *shellScope) closeQuote() { s.quotes = s.quotes[:len(s.quotes)-1] }

// These words of the shell stand where the name of a command can stand.
var (
	groupClosers = map[string]string{
		"{": "}", "if": "fi", "case": "esac", "for": "done", "select": "done", "while": "done", "until": "done",
	}
	// Behind these are words, and no command.
	wordGroups = []string{"case", "for", "select"}
	// Behind these the name is still to come.
	leadingWords = []string{"then", "do", "else", "elif", "!", "time"}
	assignedWord = regexp.MustCompile(`^\w+\+?=`)
)

// endWord ends the current word, which can be the name of the command.
func (s *shellScope) endWord() {
	word := string(s.word)
	s.word = nil
	if word == "" || s.isNamed || assignedWord.MatchString(word) || slices.Contains(leadingWords, word) {
		return
	}
	s.line = 0 // what follows is another passage than the name
	closer, opensGroup := groupClosers[word]
	switch {
	case s.group != nil && s.group.closer == word:
		s.command, s.group = s.group, s.group.group
	case opensGroup:
		s.group = &shellCommand{group: s.group, closer: closer}
		s.command, s.isNamed = &shellCommand{group: s.group}, slices.Contains(wordGroups, word)
	default:
		s.command = &shellCommand{
			prints: word == "echo" || word == "printf", copies: word == "cat",
			isPassedOn: s.command.isPassedOn, group: s.group,
		}
		s.isNamed = true
	}
}

// endCommand ends the current command.
func (s *shellScope) endCommand() {
	s.endWord()
	s.command, s.isNamed, s.line = &shellCommand{group: s.group}, false, 0
}

// commandReader follows the commands of a script from line to line, to tell the text that
// is only printed from what a program receives. It does not follow what a function or a
// variable is used for, so text that is given to one is received.
type commandReader struct {
	// scopes has what is open, the outer one first.
	scopes []*shellScope
	// line counts the lines, and passages has those of the current one.
	line     int
	passages []passage
	// texts has the text of each passage while the line is read, which goes on byte by byte.
	texts [][]byte
	// documents has the commands of the here-documents that the line starts.
	documents []*shellCommand
	// isContinued: the line ended with a backslash that joins the next to it.
	isContinued bool
	// isLost: what is open is no longer known.
	isLost bool
}

func (r *commandReader) scope() *shellScope { return r.scopes[len(r.scopes)-1] }

// read returns the passages of the next line, whose comment is taken away.
func (r *commandReader) read(text string) []passage {
	if len(r.scopes) == 0 {
		r.scopes = []*shellScope{{command: &shellCommand{}}}
	}
	r.line++
	r.passages, r.texts, r.documents, r.isContinued = nil, nil, nil, false
	for i := 0; i < len(text); {
		i += r.step(text[i:])
	}
	if scope := r.scope(); !r.isContinued && scope.quote() == 0 {
		scope.endCommand()
	}
	for i, text := range r.texts {
		r.passages[i].text = string(text)
	}
	return r.passages
}

// isOpen reports whether a quote or a substitution is open.
func (r *commandReader) isOpen() bool {
	return slices.ContainsFunc(r.scopes, func(scope *shellScope) bool {
		return len(scope.quotes) > 0 || scope.kind == substitution || scope.kind == '`'
	})
}

// put adds text to the passage of the current command.
func (r *commandReader) put(text string) {
	scope := r.scope()
	if scope.line != r.line {
		scope.line, scope.at = r.line, len(r.passages)
		r.passages, r.texts = append(r.passages, passage{command: scope.command}), append(r.texts, nil)
	}
	r.texts[scope.at] = append(r.texts[scope.at], text...)
}

// putWord adds text that is also part of the current word.
func (r *commandReader) putWord(text string) {
	r.put(text)
	r.scope().word = append(r.scope().word, text...)
}

// open starts a scope in the current one.
func (r *commandReader) open(kind byte, group *shellCommand) {
	r.scopes = append(r.scopes, &shellScope{kind: kind, group: group, command: &shellCommand{group: group}})
}

// openSubstitution starts a scope whose output becomes a part of a command.
func (r *commandReader) openSubstitution(kind byte) {
	r.scope().word = append(r.scope().word, '$') // a name with it is not known
	r.open(kind, &shellCommand{isPassedOn: true})
}

// close ends the current scope.
func (r *commandReader) close() {
	closed := r.scope()
	closed.endWord()
	r.scopes = r.scopes[:len(r.scopes)-1]
	if closed.kind == subshell { // a "|" behind it is for all that stands in it
		scope := r.scope()
		scope.command, scope.isNamed, scope.line = closed.group, false, 0
	}
}

// step reads what rest starts with, and returns its length.
func (r *commandReader) step(rest string) int {
	scope := r.scope()
	quote := scope.quote()
	switch {
	case rest[0] == '\\' && quote != '\'':
		if len(rest) == 1 {
			r.isContinued = true
			return 1
		}
		r.put(rest[:2])
		scope.word = append(scope.word, rest[1])
		return 2
	case quote == '\'' || quote == ansiQuote:
		if rest[0] == '\'' {
			scope.closeQuote()
		} else {
			r.putWord(rest[:1])
		}
		return 1
	case strings.HasPrefix(rest, "$("):
		r.openSubstitution(substitution)
		return 2
	case strings.HasPrefix(rest, "${"):
		scope.word = append(scope.word, '$')
		scope.openQuote(expansion)
		return 2
	case strings.HasPrefix(rest, "$'") && quote == 0:
		scope.openQuote(ansiQuote)
		return 2
	}
	return r.stepMark(scope, quote, rest)
}

// stepMark is step for what is no escape and starts with no "$".
func (r *commandReader) stepMark(scope *shellScope, quote byte, rest string) int {
	// In "${a:-it's}" within double quotes the apostrophe is a character.
	isInDouble := quote == '"' || quote == expansion && slices.Contains(scope.quotes, '"')
	switch c := rest[0]; {
	case c == '`' && scope.kind == '`':
		r.close()
	case c == '`':
		r.openSubstitution('`')
	case c == '"' && quote == '"', c == '}' && quote == expansion:
		scope.closeQuote()
	case c == '"', c == '\'' && !isInDouble:
		scope.openQuote(c)
	case quote != 0:
		r.putWord(rest[:1])
	default:
		return r.stepOperator(scope, rest)
	}
	return 1
}

// harmlessTarget is a redirection that ends at the one who reads the output.
var harmlessTarget = regexp.MustCompile(`^(>(?:&[ \t]*(?:\d+|-)|>?[&|]?[ \t]*"?/dev/(?:stdout|stderr|tty|null)"?))(?:[\s;|&)]|$)`)

// stepOperator is step outside of quotes.
func (r *commandReader) stepOperator(scope *shellScope, rest string) int {
	switch rest[0] {
	case ' ', '\t':
		scope.endWord()
		r.put(rest[:1])
	case ';':
		scope.endCommand()
	case '&':
		if !strings.HasPrefix(rest, "&>") {
			scope.endCommand()
		}
	case '|':
		if strings.HasPrefix(rest, "||") {
			scope.endCommand()
			return 2
		}
		scope.endWord()
		scope.command.isPassedOn = true
		scope.endCommand()
	case '(':
		isList := len(scope.word) > 0 // as in "a=(b)"
		scope.endWord()
		r.open(subshell, &shellCommand{isPassedOn: isList, group: scope.group})
	case ')':
		if isPattern := scope.group != nil && scope.group.closer == "esac"; isPattern || scope.kind != subshell && scope.kind != substitution {
			scope.endCommand()
		} else {
			r.close()
		}
	case '<', '>':
		return r.stepRedirection(scope, rest)
	default:
		r.putWord(rest[:1])
	}
	return 1
}

// stepRedirection is step for a "<" or a ">" outside of quotes.
func (r *commandReader) stepRedirection(scope *shellScope, rest string) int {
	scope.endWord()
	switch {
	case strings.HasPrefix(rest, "<("):
		r.openSubstitution(substitution)
		return 2
	case strings.HasPrefix(rest, "<<<"):
		return 3
	case strings.HasPrefix(rest, "<<"):
		r.documents = append(r.documents, scope.command)
		return 2
	case rest[0] == '<':
		return 1
	}
	if target := harmlessTarget.FindStringSubmatch(rest); target != nil {
		return len(target[1])
	}
	scope.command.isPassedOn = true
	if strings.HasPrefix(rest, ">(") {
		r.openSubstitution(substitution)
		return 2
	}
	return len(rest) - len(strings.TrimLeft(rest, ">&|"))
}

// fenceMark is the line that starts or ends a fence. It can stand in a quote or an item.
var fenceMark = regexp.MustCompile("^([ \\t>]*)((?:(?:[-*+]|\\d+[.)])[ \\t]+)*)(`{3,}|~{3,})([^`]*)$")

// pageReader reads a page line by line. What stands in a fence is there to be copied, so
// it is read as a script, whatever language the fence names.
type pageReader struct {
	// fence is the mark that opened the fence, or empty outside of one.
	fence string
	// isQuoted: the fence stands in a quote, whose marks are no part of the script.
	isQuoted bool
	shell    shellReader
}

// read returns the next line of the page.
func (r *pageReader) read(line string) pageLine {
	mark := fenceMark.FindStringSubmatch(line)
	switch {
	case r.fence == "" && mark != nil:
		*r = pageReader{fence: mark[3], isQuoted: strings.Contains(mark[1], ">"), shell: shellReader{rel: ".sh"}}
		return pageLine{text: line}
	case r.fence == "":
		return pageLine{text: line}
	case len(mark) > 4 && mark[2] == "" && strings.HasPrefix(mark[3], r.fence) && strings.TrimSpace(mark[4]) == "":
		r.fence = ""
		return pageLine{text: line}
	}
	if r.isQuoted {
		line = strings.TrimLeft(line, " \t>")
	}
	return pageLine{text: line, isScript: true, parts: r.shell.readEachWay(line)}
}

// carriesOn reports whether line carries on the prose of previous: both are
// comments, or both are document text, neither is empty, and no new block starts
// between them. A comment above a command is neither.
func carriesOn(previous, line pageLine) bool {
	if previous.isScript != line.isScript || previous.isComment() != line.isComment() || !line.isComment() && line.isScript {
		return false
	}
	content := func(text string) string {
		if !line.isScript {
			return strings.TrimSpace(strings.TrimLeft(text, " \t>")) // a "#" is a heading here
		}
		return strings.TrimLeft(strings.TrimLeft(strings.TrimSpace(text), "#"), " \t>")
	}
	before, after := content(previous.text), content(line.text)
	return before != "" && after != "" &&
		!wholeBlock.MatchString(before) && !wholeBlock.MatchString(after) && !itemStart.MatchString(after)
}

// canGoOn reports whether a line that is not known could carry on the prose of this one.
func (l pageLine) canGoOn() bool {
	next := pageLine{text: "x", isScript: l.isScript}
	if l.isComment() {
		next.text = "#x"
	}
	return carriesOn(l, next)
}

// scanTextForPrivileged reads a documentation, shell or YAML file, and reports also what
// stands before a line that cannot be read.
func scanTextForPrivileged(root, rel string) ([]Finding, error) {
	var lines []pageLine
	page, script := pageReader{}, shellReader{rel: rel}
	err := scanLines(root, rel, func(_ int, _, line string) {
		if hasExt(rel, ".md") {
			lines = append(lines, page.read(line))
			return
		}
		lines = append(lines, pageLine{text: line, isScript: true, parts: script.readEachWay(line)})
	})
	return privilegedIn(rel, lines, err), err
}

// privilegedIn judges the lines of a file block by block. A command is a block by itself.
// err is what ended the reading early, or nil. The prose of a block that it can have cut is
// not judged, because its warning can stand in what is missing.
func privilegedIn(rel string, lines []pageLine, err error) []Finding {
	if err != nil && !errors.Is(err, bufio.ErrTooLong) && len(lines) > 0 {
		lines = lines[:len(lines)-1] // the scanner also hands out half a line
	}
	var findings []Finding
	for start := 0; start < len(lines); {
		if line := lines[start]; line.isScript && !line.isComment() {
			if line.offers() {
				findings = append(findings, privilegedFinding(rel, start+1))
			}
			start++
			continue
		}
		block := []string{lines[start].text}
		end := start + 1
		for ; end < len(lines) && carriesOn(lines[end-1], lines[end]); end++ {
			block = append(block, lines[end].text)
		}
		var offers []int
		if err == nil || end < len(lines) || !lines[end-1].canGoOn() {
			offers = mentionsWithoutWarning(block)
		}
		for i := range block {
			if slices.Contains(offers, i) || lines[start+i].runsFlag() {
				findings = append(findings, privilegedFinding(rel, start+i+1))
			}
		}
		start = end
	}
	return findings
}
