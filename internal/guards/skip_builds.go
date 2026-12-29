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
	"go/ast"
	"go/build"
	"go/build/constraint"
	"io"
	"slices"
	"strings"
)

// maxBuilds bounds how many combinations of files one package is resolved in.
const maxBuilds = 256

// errTooManyBuilds reports a package whose build tags allow more combinations
// than maxBuilds. Leaving some out could lose a finding without a word.
var errTooManyBuilds = errors.New("guards: too many combinations of build tags declare the same names")

// declarations maps what a group of files declares to whether the declaration
// can give another file a type.
type declarations map[string]bool

// buildGroup holds files that are always compiled together.
type buildGroup struct {
	files    []*skipFile
	declares declarations
}

// packageBuilds returns the sets of files that can be compiled together, each
// as large as possible. Files with different build tags can declare the same
// name, and only one of them is in a build; every build is part of some set.
func packageBuilds(files []*skipFile) ([][]*skipFile, error) {
	groups, optional := buildGroups(files)
	conflicts := make([][]bool, len(groups)+len(optional))
	for i := range conflicts {
		conflicts[i] = make([]bool, len(conflicts))
	}
	for i := range groups {
		for j := range i {
			clash := groups[i].declares.clash(groups[j].declares)
			conflicts[i][j], conflicts[j][i] = clash, clash
		}
	}
	// The entries past the groups hold no file: each stands for a build without
	// the group it excludes.
	for i, group := range optional {
		absent := len(groups) + i
		conflicts[group][absent], conflicts[absent][group] = true, true
	}

	sets, complete := independentSets(conflicts, maxBuilds)
	if !complete {
		return nil, errTooManyBuilds
	}
	var builds [][]*skipFile
	for _, set := range sets {
		var build []*skipFile
		for _, group := range set {
			if group < len(groups) {
				build = append(build, groups[group].files...)
			}
		}
		if len(build) > 0 {
			builds = append(builds, build)
		}
	}
	return builds, nil
}

// buildGroups splits files by their build constraint. optional are the groups
// whose absence changes a call without leaving a name undeclared: a method with
// a watched name hides the one of an embedded testing handle.
func buildGroups(files []*skipFile) (groups []buildGroup, optional []int) {
	var keys []string
	byKey := map[string][]*skipFile{}
	for _, file := range files {
		key := buildKey(file)
		if byKey[key] == nil {
			keys = append(keys, key)
		}
		byKey[key] = append(byKey[key], file)
	}
	for _, key := range keys {
		first := len(groups)
		together, compiles := declarations{}, true
		for _, file := range byKey[key] {
			own := declared(file.syntax)
			compiles = compiles && !own.clash(together)
			for name, givesType := range own {
				together[name] = together[name] || givesType
			}
			groups = append(groups, buildGroup{[]*skipFile{file}, own})
		}
		// Files that repeat a name are not one package: scripts, each run alone.
		if compiles {
			groups = append(groups[:first], buildGroup{byKey[key], together})
		}
		for i := first; key != "" && i < len(groups); i++ {
			if groups[i].hidesHandle() {
				optional = append(optional, i)
			}
		}
	}
	return groups, optional
}

// hidesHandle reports whether the group declares a method with a watched name.
func (g buildGroup) hidesHandle() bool {
	for name := range g.declares {
		if _, method, isMethod := strings.Cut(name, "."); isMethod {
			if _, watched := skipMethods[method]; watched {
				return true
			}
		}
	}
	return false
}

// clash reports whether both declare one name in a way that matters to a third
// file. Two functions without a result give it nothing to tell them apart.
func (d declarations) clash(other declarations) bool {
	for name, givesType := range d {
		if otherGivesType, both := other[name]; both && (givesType || otherGivesType) {
			return true
		}
	}
	return false
}

// declared collects the package-level names of a file; a method is "Type.Name".
func declared(file *ast.File) declarations {
	names := declarations{}
	for _, decl := range file.Decls {
		switch decl := decl.(type) {
		case *ast.FuncDecl:
			name := decl.Name.Name
			if decl.Recv != nil && len(decl.Recv.List) > 0 {
				name = receiverName(decl.Recv.List[0].Type) + "." + name
			}
			names[name] = decl.Type.Results != nil
		case *ast.GenDecl:
			for _, spec := range decl.Specs {
				switch spec := spec.(type) {
				case *ast.TypeSpec:
					names[spec.Name.Name] = true
				case *ast.ValueSpec:
					for _, name := range spec.Names {
						names[name.Name] = true
					}
				}
			}
		}
	}
	delete(names, "_")
	return names
}

// receiverName is the name of a method's receiver type, without pointer and
// type parameters.
func receiverName(expr ast.Expr) string {
	for {
		switch e := expr.(type) {
		case *ast.StarExpr:
			expr = e.X
		case *ast.ParenExpr:
			expr = e.X
		case *ast.IndexExpr:
			expr = e.X
		case *ast.IndexListExpr:
			expr = e.X
		case *ast.Ident:
			return e.Name
		default:
			return ""
		}
	}
}

// buildKey names what decides whether a file is compiled. Files with one key
// are compiled together or not at all; the empty key is always compiled.
func buildKey(file *skipFile) string {
	var parts []string
	for _, group := range file.syntax.Comments {
		for _, comment := range group.List {
			if comment.Pos() < file.syntax.Package && (constraint.IsGoBuild(comment.Text) || constraint.IsPlusBuild(comment.Text)) {
				parts = append(parts, comment.Text)
			}
		}
	}
	for _, spec := range file.syntax.Imports {
		if spec.Path.Value == `"C"` {
			parts = append(parts, "cgo")
		}
	}

	name := strings.TrimSuffix(file.rel[strings.LastIndexByte(file.rel, '/')+1:], ".go")
	if trimmed, isTest := strings.CutSuffix(name, "_test"); isTest {
		name = trimmed
		parts = append(parts, "test")
	}
	words := strings.Split(name, "_")
	for _, word := range words[max(1, len(words)-2):] {
		if isPlatform(word) {
			parts = append(parts, word)
		}
	}
	return strings.Join(parts, "\n")
}

// isPlatform reports whether a file name that ends in word is compiled for one
// platform only. go/build knows the list and does not export it.
func isPlatform(word string) bool {
	context := build.Context{
		GOOS: "none", GOARCH: "none", Compiler: "gc",
		OpenFile: func(string) (io.ReadCloser, error) {
			return io.NopCloser(strings.NewReader("package p\n")), nil
		},
	}
	match, err := context.MatchFile("", "x_"+word+".go")
	return err == nil && !match
}

// independentSets returns the largest sets of members without a conflict: no
// other member fits into any of them. It gives up after limit sets.
func independentSets(conflicts [][]bool, limit int) (sets [][]int, complete bool) {
	without := func(members []int, member int) []int {
		var kept []int
		for _, other := range members {
			if other != member && !conflicts[member][other] {
				kept = append(kept, other)
			}
		}
		return kept
	}

	// Bron and Kerbosch: extend chosen by each candidate; done holds the
	// members whose sets are already complete.
	var extend func(chosen, candidates, done []int) bool
	extend = func(chosen, candidates, done []int) bool {
		if len(candidates) == 0 {
			if len(done) == 0 {
				sets = append(sets, chosen)
			}
			return len(sets) <= limit
		}
		// A set without the pivot holds something the pivot conflicts with, so
		// only those branches are needed. The pivot with the fewest is taken.
		var branches []int
		for i, pivot := range slices.Concat(candidates, done) {
			var needed []int
			for _, candidate := range candidates {
				if candidate == pivot || conflicts[pivot][candidate] {
					needed = append(needed, candidate)
				}
			}
			if i == 0 || len(needed) < len(branches) {
				branches = needed
			}
		}
		for _, member := range branches {
			if !extend(append(slices.Clone(chosen), member), without(candidates, member), without(done, member)) {
				return false
			}
			candidates = slices.DeleteFunc(slices.Clone(candidates), func(other int) bool { return other == member })
			done = append(slices.Clone(done), member)
		}
		return true
	}

	all := make([]int, len(conflicts))
	for i := range all {
		all[i] = i
	}
	complete = extend(nil, all, nil)
	return sets, complete
}
