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
		for _, file := range files {
			if file.compiledIn(setting) {
				build = append(build, file)
			}
		}
		same := func(other []*skipFile) bool { return slices.Equal(other, build) }
		if len(build) > 0 && !slices.ContainsFunc(builds, same) {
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

// compiledIn reports whether the file is compiled when exactly the terms of the
// setting hold.
func (f *skipFile) compiledIn(setting []string) bool {
	for _, expr := range f.constraints {
		if !expr.Eval(func(tag string) bool {
			return slices.Contains(setting, tag) || tag == scriptTag && slices.Contains(setting, f.scriptTerm())
		}) {
			return false
		}
	}
	return true
}

// scriptTerm holds when the file is the only script of the build.
func (f *skipFile) scriptTerm() string { return scriptTag + " " + f.rel }

// buildSettings lists the settings of the terms in the files' constraints that
// can hold together, each as the terms that hold.
func buildSettings(files []*skipFile) ([][]string, error) {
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

	// One choice of each list is made. The nil entries of the first two stand
	// for a system and an architecture that no file names.
	systems, architectures := [][]string{nil}, [][]string{nil}
	var free [][][]string
	for _, term := range terms {
		isSystem, isArchitecture := platformTerm(term)
		switch {
		case isSystem:
			// go/build knows what else holds: unix, and linux for android.
			context := build.Context{GOOS: term}
			systems = append(systems, slices.DeleteFunc(slices.Clone(terms), func(other string) bool {
				return !matches(context, "x.go", "//go:build "+other)
			}))
		case isArchitecture:
			architectures = append(architectures, []string{term})
		case term == "unix":
			systems = append(systems, []string{term})
		case strings.HasPrefix(term, "go1."):
			if slices.Contains(build.Default.ReleaseTags, term) {
				free = append(free, [][]string{{term}})
			}
		case term == scriptTag:
			free = append(free, scripts)
		default:
			free = append(free, [][]string{nil, {term}})
		}
	}

	settings := [][]string{nil}
	for _, choices := range append(free, systems, architectures) {
		if len(settings)*len(choices) > maxBuilds {
			return nil, errTooManyBuilds
		}
		var extended [][]string
		for _, setting := range settings {
			for _, choice := range choices {
				extended = append(extended, slices.Concat(setting, choice))
			}
		}
		settings = extended
	}
	return settings, nil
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
