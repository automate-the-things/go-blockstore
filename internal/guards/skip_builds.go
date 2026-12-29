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
	"errors"
	"fmt"
	"go/ast"
	"go/build"
	"go/build/constraint"
	"io"
	"path"
	"slices"
	"strings"
)

// maxBuilds bounds how many settings of its build terms one package is read in.
// Settings that no file can tell apart count once.
const maxBuilds = 256

// errTooManyBuilds reports a package whose build terms allow more settings than
// maxBuilds. Leaving some out could lose a finding without a word.
var errTooManyBuilds = errors.New("guards: too many combinations of build tags")

const (
	// testTerm holds in a test build. No tag can be spelled like it.
	testTerm = "test build"
	// scriptTag marks files that are run by name and are in no build.
	scriptTag = "ignore"
)

// What is left of a constraint that is decided. No tag can be spelled like them.
var (
	always constraint.Expr = &constraint.TagExpr{Tag: "always holds"}
	never  constraint.Expr = &constraint.TagExpr{Tag: "never holds"}
)

// packageBuilds returns the distinct sets of files that are compiled together
// under some setting of the build terms the files use.
func packageBuilds(files []*skipFile) ([][]*skipFile, error) {
	settings, err := buildSettings(files)
	if err != nil {
		return nil, err
	}
	var builds [][]*skipFile
	for _, setting := range settings {
		var build []*skipFile
		for i, file := range files {
			if setting[i] == always {
				build = append(build, file)
			}
		}
		if len(build) > 0 {
			builds = append(builds, build)
		}
	}
	// A file that no setting compiles is still read, alone.
	for _, file := range files {
		holds := func(build []*skipFile) bool { return slices.Contains(build, file) }
		if !slices.ContainsFunc(builds, holds) {
			builds = append(builds, []*skipFile{file})
		}
	}
	return builds, nil
}

// scriptTerm holds when the file is the only script of the build.
func (f *skipFile) scriptTerm() string { return scriptTag + " " + f.rel }

// termGroup is a list of terms that are decided together: one of the choices is
// made, and its terms hold and the others do not.
type termGroup struct {
	terms   []string
	choices [][]string
}

// buildSettings lists the settings of the terms in the files' constraints that
// can hold together, each as what it leaves of the constraints of every file:
// always or never. No two of them are the same.
func buildSettings(files []*skipFile) ([][]constraint.Expr, error) {
	start := make([]constraint.Expr, len(files))
	for i, file := range files {
		start[i] = always
		for _, expr := range file.constraints {
			start[i] = &constraint.AndExpr{X: start[i], Y: expr}
		}
	}
	settings := [][]constraint.Expr{start}
	for _, group := range termGroups(files) {
		// Settings that leave the same of every file stay the same, whatever the
		// terms that are still open do, so one of them stands for all.
		seen := map[string]bool{}
		var extended [][]constraint.Expr
		for _, setting := range settings {
			for _, choice := range group.choices {
				left, key := group.decide(files, setting, choice)
				if seen[key] {
					continue
				}
				if len(extended) == maxBuilds {
					return nil, errTooManyBuilds
				}
				seen[key] = true
				extended = append(extended, left)
			}
		}
		settings = extended
	}
	return settings, nil
}

// decide returns what the choice leaves of the constraint of every file, and a
// key that is the same only for settings that leave the same.
func (g termGroup) decide(files []*skipFile, setting []constraint.Expr, choice []string) ([]constraint.Expr, string) {
	left := make([]constraint.Expr, len(files))
	var key strings.Builder
	for i, file := range files {
		left[i] = settle(setting[i], func(term *constraint.TagExpr) constraint.Expr {
			switch {
			case !slices.Contains(g.terms, term.Tag):
				return term
			case slices.Contains(choice, term.Tag), term.Tag == scriptTag && slices.Contains(choice, file.scriptTerm()):
				return always
			}
			return never
		})
		key.WriteString(canonical(left[i]) + ";")
	}
	return left, key.String()
}

// settle replaces each term of expr by what decide returns for it, and leaves out
// what no longer matters.
func settle(expr constraint.Expr, decide func(*constraint.TagExpr) constraint.Expr) constraint.Expr {
	switch e := expr.(type) {
	case *constraint.TagExpr:
		return decide(e)
	case *constraint.NotExpr:
		switch x := settle(e.X, decide); x {
		case always:
			return never
		case never:
			return always
		default:
			return &constraint.NotExpr{X: x}
		}
	case *constraint.AndExpr:
		x, y := settle(e.X, decide), settle(e.Y, decide)
		switch {
		case x == never || y == always:
			return x
		case y == never || x == always:
			return y
		}
		return &constraint.AndExpr{X: x, Y: y}
	case *constraint.OrExpr:
		x, y := settle(e.X, decide), settle(e.Y, decide)
		switch {
		case x == always || y == never:
			return x
		case y == always || x == never:
			return y
		}
		return &constraint.OrExpr{X: x, Y: y}
	}
	return expr
}

// canonical spells expr without regard to the order and the repetition of its
// operands. Expressions with one spelling hold under the same terms.
func canonical(expr constraint.Expr) string {
	operator := " || "
	switch e := expr.(type) {
	case *constraint.TagExpr:
		return e.Tag
	case *constraint.NotExpr:
		return "!" + canonical(e.X)
	case *constraint.AndExpr:
		operator = " && "
	}
	parts := operands(expr, operator == " && ")
	slices.Sort(parts)
	parts = slices.Compact(parts)
	if len(parts) == 1 {
		return parts[0]
	}
	return "(" + strings.Join(parts, operator) + ")"
}

// operands spells the operands of a chain of one operator, AND or OR.
func operands(expr constraint.Expr, isAnd bool) []string {
	switch e := expr.(type) {
	case *constraint.AndExpr:
		if isAnd {
			return append(operands(e.X, isAnd), operands(e.Y, isAnd)...)
		}
	case *constraint.OrExpr:
		if !isAnd {
			return append(operands(e.X, isAnd), operands(e.Y, isAnd)...)
		}
	}
	return []string{canonical(expr)}
}

// termGroups returns the terms in the files' constraints, with the choices that
// can be made between them.
func termGroups(files []*skipFile) []termGroup {
	var terms []string
	// Scripts can repeat a name, so each is read alone, and all of them together.
	scripts := [][]string{nil, {scriptTag}}
	for _, file := range files {
		isScript := false
		for _, expr := range file.constraints {
			expr.Eval(func(tag string) bool {
				isScript = isScript || tag == scriptTag
				if !slices.Contains(terms, tag) {
					terms = append(terms, tag)
				}
				return true
			})
		}
		if isScript {
			scripts = append(scripts, []string{file.scriptTerm()})
		}
	}

	// The nil choices of the first two stand for a system and an architecture that
	// no file names.
	systems, architectures := termGroup{choices: [][]string{nil}}, termGroup{choices: [][]string{nil}}
	var groups []termGroup
	for _, term := range terms {
		isSystem, isArchitecture := platformTerm(term)
		choices := [][]string{nil, {term}}
		switch {
		case isSystem:
			// go/build knows what else holds: unix, and linux for android.
			context := build.Context{GOOS: term}
			systems.terms = append(systems.terms, term)
			systems.choices = append(systems.choices, slices.DeleteFunc(slices.Clone(terms), func(other string) bool {
				return !matches(context, "x.go", "//go:build "+other)
			}))
			continue
		case isArchitecture:
			architectures.terms = append(architectures.terms, term)
			architectures.choices = append(architectures.choices, []string{term})
			continue
		case term == "unix":
			systems.terms = append(systems.terms, term)
			systems.choices = append(systems.choices, []string{term})
			continue
		case strings.HasPrefix(term, "go1."):
			choices = choices[:1]
			if slices.Contains(build.Default.ReleaseTags, term) {
				choices = [][]string{{term}}
			}
		case term == scriptTag:
			choices = scripts
		}
		groups = append(groups, termGroup{terms: []string{term}, choices: choices})
	}
	return append(groups, systems, architectures)
}

// buildConstraints returns the conditions that all have to hold for the go
// command to compile a file: its constraint lines, its name and its use of cgo.
func buildConstraints(rel string, syntax *ast.File) ([]constraint.Expr, error) {
	var exprs, plusBuild []constraint.Expr
	for _, group := range syntax.Comments {
		for _, comment := range group.List {
			isGoBuild := constraint.IsGoBuild(comment.Text)
			// A +build line counts only with a blank line before the package clause.
			isPlusBuild := group != syntax.Doc && constraint.IsPlusBuild(comment.Text)
			if comment.Pos() > syntax.Package || !isGoBuild && !isPlusBuild {
				continue
			}
			expr, err := constraint.Parse(comment.Text)
			if err != nil {
				return nil, fmt.Errorf("%s: %w", rel, err)
			}
			if isGoBuild {
				exprs = append(exprs, expr)
			} else {
				plusBuild = append(plusBuild, expr)
			}
		}
	}
	if len(exprs) == 0 {
		exprs = plusBuild
	}
	require := func(term string) { exprs = append(exprs, &constraint.TagExpr{Tag: term}) }

	if slices.ContainsFunc(syntax.Imports, func(spec *ast.ImportSpec) bool { return spec.Path.Value == `"C"` }) {
		require("cgo")
	}
	name := path.Base(rel)
	if strings.HasSuffix(name, "_test.go") {
		require(testTerm)
	}
	if name[0] == '_' || name[0] == '.' {
		// The go command compiles such a file only when it is named, like a script.
		require(scriptTag)
	}
	stem, _, _ := strings.Cut(name, ".")
	words := strings.Split(strings.TrimSuffix(stem, "_test"), "_")
	if last := len(words) - 1; last > 0 {
		isSystem, isArchitecture := platformTerm(words[last])
		if isSystem || isArchitecture {
			require(words[last])
		}
		if isArchitecture && last > 1 {
			if isSystem, _ := platformTerm(words[last-1]); isSystem {
				require(words[last-1])
			}
		}
	}
	return exprs, nil
}

// platformTerm reports whether word is a GOOS or a GOARCH. go/build does not
// export its lists, but it leaves out a file whose name ends in another one.
func platformTerm(word string) (isSystem, isArchitecture bool) {
	if matches(build.Context{}, "x_"+word+".go", "") {
		return false, false
	}
	isSystem = !matches(build.Context{GOARCH: "amd64"}, "x_"+word+"_amd64.go", "")
	return isSystem, !isSystem
}

// matches reports whether go/build compiles a file of this name that starts
// with this line.
func matches(context build.Context, name, line string) bool {
	context.OpenFile = func(string) (io.ReadCloser, error) {
		return io.NopCloser(strings.NewReader(line + "\n\npackage p\n")), nil
	}
	match, err := context.MatchFile("", name)
	return err == nil && match
}
