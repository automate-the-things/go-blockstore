// Copyright (c) 2025 Jeremy Hahn
// Copyright (c) 2025 Automate The Things, LLC
//
// This file is part of go-blockstore.
//
// Licensed under the Apache License, Version 2.0; you may not use this file
// except in compliance with the License. See the LICENSE file or visit
// https://www.apache.org/licenses/LICENSE-2.0
//
// Distributed on an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
// KIND, either express or implied.
// SPDX-License-Identifier: Apache-2.0

//go:build unix

package guards

import (
	"cmp"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// The tests of this package make the full check only where CI is "true": see
// ciWeaker. `docker run` passes no variable of the caller by itself, so without the
// option the container suite is green with checks left out. This runs the target of the
// Makefile with a docker that does nothing but write down what it is asked to run.
func TestContainerSuiteSetsCI(t *testing.T) {
	t.Parallel()
	gnu := hostMake(t)
	if gnu == "" {
		return
	}
	root := repoRoot(t)
	source, err := os.ReadFile(filepath.Join(root, "Makefile"))
	if err != nil {
		t.Fatal(err)
	}
	for _, buildx := range []bool{false, true} {
		for _, env := range [][]string{nil, {"CI=false"}, {"CI=true"}} {
			if err := checkContainerCI(t, containerRun{make: gnu, root: root, makefile: string(source), env: env, buildx: buildx}); err != nil {
				t.Errorf("a caller with %q, buildx %t: %v", env, buildx, err)
			}
		}
	}

	// The check notices each of these.
	const option, image, run = " -e CI=true \\\n", "\t\t\"$$image\" go test ", "\tdocker run --rm \\\n"
	for _, m := range []struct{ name, old, broken string }{
		{"no option", option, " \\\n"},
		{"the value of the caller", option, " -e CI \\\n"},
		{"another value", option, " -e CI=1 \\\n"},
		{"a second value", image, "\t\t-e CI=false " + strings.TrimLeft(image, "\t")},
		{"a second value in the long form", image, "\t\t--env CI=false " + strings.TrimLeft(image, "\t")},
		{"a file of variables", run, run + "\t\t--env-file /dev/null \\\n"},
		{"a command that takes it back", image, "\t\t\"$$image\" env -u CI go test "},
	} {
		t.Run(m.name, func(t *testing.T) {
			t.Parallel()
			if n := strings.Count(string(source), m.old); n != 1 {
				t.Fatalf("the Makefile holds %q %d times, want once", m.old, n)
			}
			broken := strings.Replace(string(source), m.old, m.broken, 1)
			for _, buildx := range []bool{false, true} {
				if err := checkContainerCI(t, containerRun{make: gnu, root: root, makefile: broken, env: []string{"CI=true"}, buildx: buildx}); !errors.Is(err, errContainerCI) {
					t.Errorf("%q in place of %q, buildx %t: %v, want %v", m.broken, m.old, buildx, err, errContainerCI)
				}
			}
		})
	}
}

// A builder of buildx can keep the image to itself, and only --load puts it where
// `docker run` looks. A docker without buildx refuses the option. So each of these
// mistakes passes with one of the two, and only the other one shows it.
func TestContainerSuiteLoadsTheImage(t *testing.T) {
	t.Parallel()
	gnu := hostMake(t)
	if gnu == "" {
		return
	}
	root := repoRoot(t)
	source, err := os.ReadFile(filepath.Join(root, "Makefile"))
	if err != nil {
		t.Fatal(err)
	}
	const with, without = "load=--load ;;", "load= ;;"
	for _, m := range []struct {
		name, old, broken string
		buildx            bool   // the docker that shows it
		says              string // what that docker says
	}{
		{"--load never given", with, without, true, containerNoImage},
		{"--load always given", without, with, false, containerNoOption},
	} {
		t.Run(m.name, func(t *testing.T) {
			t.Parallel()
			if n := strings.Count(string(source), m.old); n != 1 {
				t.Fatalf("the Makefile holds %q %d times, want once", m.old, n)
			}
			target := containerRun{make: gnu, root: root, makefile: strings.Replace(string(source), m.old, m.broken, 1), buildx: m.buildx}
			if err := checkContainerCI(t, target); err == nil || !strings.Contains(err.Error(), m.says) {
				t.Errorf("buildx %t: %v, want %q", target.buildx, err, m.says)
			}
			target.buildx = !m.buildx
			if err := checkContainerCI(t, target); err != nil {
				t.Errorf("buildx %t: %v", target.buildx, err)
			}
		})
	}
}

// Where the directory of the stand-ins is mounted without the right to run a program,
// the shell passes over them. The docker of the host is then the next one in PATH, and
// it would build an image and start a container.
func TestContainerSuiteReachesNoDocker(t *testing.T) {
	t.Parallel()
	gnu := hostMake(t)
	if gnu == "" {
		return
	}
	root := repoRoot(t)
	source, err := os.ReadFile(filepath.Join(root, "Makefile"))
	if err != nil {
		t.Fatal(err)
	}
	const run = "\tdocker run --rm \\\n"
	for _, c := range []struct {
		name, old, broken   string
		open, dead, reached bool
	}{
		{name: "a stand-in that cannot run"},
		// What the check is there for: this caller has another docker behind the stand-ins.
		{name: "another docker behind it", open: true, reached: true},
		// Where no stand-in can run, that one cannot either. The next one is the real one.
		{name: "another docker behind it that cannot run", open: true, dead: true},
		{name: "a docker by its path in the recipe", old: run, broken: strings.Replace(run, "docker", "/usr/bin/docker", 1)},
		{name: "a docker by its path when the Makefile is read", old: "GO_VERSION := ", broken: "SEEN := $(shell /usr/bin/docker info)\nGO_VERSION := "},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			makefile := string(source)
			if c.old != "" {
				if makefile = strings.Replace(makefile, c.old, c.broken, 1); makefile == string(source) {
					t.Fatalf("the Makefile does not hold %q", c.old)
				}
			}
			// host stands for the docker that a PATH finds first, and next for the one after it.
			host, next := t.TempDir(), t.TempDir()
			called, calledNext := filepath.Join(host, "called"), filepath.Join(next, "called")
			ciProgram(t, filepath.Join(host, "docker"), "#!/bin/sh\necho \"$*\" >> '"+called+"'\n")
			ciProgram(t, filepath.Join(next, "docker"), "#!/bin/sh\necho \"$*\" >> '"+calledNext+"'\n")
			if c.dead {
				if err := os.Chmod(filepath.Join(host, "docker"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			target := containerRun{
				make: gnu, root: root, makefile: makefile, env: []string{"CI=true"}, disabled: c.old == "",
				path: strings.Join([]string{host, next, os.Getenv("PATH")}, string(os.PathListSeparator)),
			}
			if c.open {
				target.behind = host
			}
			err := checkContainerCI(t, target)
			if err == nil || errors.Is(err, errContainerCI) {
				t.Errorf("the target ended with %v, want an error of its own", err)
			}
			if c.old != "" && !errors.Is(err, errContainerPath) {
				t.Errorf("%v, want %v", err, errContainerPath)
			}
			if _, err := os.Lstat(called); (err == nil) != c.reached {
				t.Errorf("the docker of the host was called: %t, want %t", err == nil, c.reached)
			}
			if _, err := os.Lstat(calledNext); err == nil {
				t.Error("the docker of the host that comes next was called, and it could be the real one")
			}
		})
	}
}

var (
	errContainerCI   = errors.New("the container suite does not run with CI=true")
	errContainerPath = errors.New("the Makefile names a program by its path, and no stand-in can take its place")
)

// containerTools are the programs of the host that the target runs, and make when it
// reads the Makefile. A shell is not in PATH for make, which knows where it is.
var containerTools = []string{"awk", "cat", "mktemp", "rm"}

// containerRun is a Makefile, and who runs its test-container.
type containerRun struct {
	make           string // GNU make
	root, makefile string
	env            []string // more variables of the caller
	path           string   // the PATH of the caller, for containerTools; empty for the one of this process
	disabled       bool     // the docker of the test cannot run
	behind         string   // one directory that comes behind the stand-ins, or empty
	buildx         bool     // the docker of the test builds with buildx: see containerDocker
}

// What the docker of the test says when it has no image to run, and when it does not
// know --load.
const (
	containerNoImage  = "Unable to find image"
	containerNoOption = "unknown flag: --load"
)

// containerDocker is a docker that builds nothing, and writes down what it is asked to
// run. With buildx its builder keeps the image to itself unless the build has --load,
// and then `docker run` does not find it. Without buildx the image is always there, and
// --load is an option that the build does not know. The help of each is as the real one
// prints it, cut down to a few options.
func containerDocker(image string, buildx bool) string {
	has, help := "", `Usage:  docker build [OPTIONS] PATH | URL | -

Build an image from a Dockerfile

Options:
      --build-arg list          Set build-time variables
      --iidfile string          Write the image ID to the file
      --label list              Set metadata for an image`
	if buildx {
		has, help = "yes", `Usage:  docker buildx build [OPTIONS] PATH | URL | -

Start a build

Options:
      --build-arg stringArray         Set build-time variables
      --iidfile string                Write the image ID to a file
      --label stringArray             Set metadata for an image
      --load                          Shorthand for "--output=type=docker"`
	}
	return `#!/bin/sh
image='` + image + `' buildx='` + has + `' help='` + help + `'
case "$1" in
run)
	if ! [ -e "$ASKED.image" ]; then echo "` + containerNoImage + ` '$image' locally" >&2; exit 125; fi
	printf '%s\n' "$@" > "$ASKED" ;;
build)
	load= file=
	while [ "$#" -gt 0 ]; do
		case "$1" in
		--help) printf '%s\n' "$help"; exit 0 ;;
		--iidfile) file=$2 ;;
		--load)
			if [ -z "$buildx" ]; then echo '` + containerNoOption + `' >&2; exit 125; fi
			load=yes ;;
		esac
		shift
	done
	if [ -z "$buildx" ] || [ -n "$load" ]; then : > "$ASKED.image"; fi
	if [ -n "$file" ]; then printf '%s' "$image" > "$file"; fi ;;
esac
`
}

// containerByPath returns the first line that names a program by its path: of the recipe
// of the target, or of what make runs or sets when it reads the Makefile.
func containerByPath(makefile string) string {
	inside := false
	for line := range strings.Lines(makefile) {
		if !strings.HasPrefix(line, "\t") {
			inside = strings.HasPrefix(line, "test-container:")
		}
		read := !strings.HasPrefix(line, "\t") && !strings.HasPrefix(line, "#") || strings.Contains(line, "$(shell")
		if (inside || read) && strings.Contains(line, "bin/") {
			return strings.TrimSpace(line)
		}
	}
	return ""
}

// lookIn returns every program of this name in the directories of a PATH, in their order.
func lookIn(path, name string) []string {
	var found []string
	for _, dir := range filepath.SplitList(path) {
		file := filepath.Join(dir, name)
		if info, err := os.Stat(file); err == nil && filepath.IsAbs(file) && info.Mode().IsRegular() && info.Mode()&0o111 != 0 {
			found = append(found, file)
		}
	}
	return found
}

// gnuMake returns the first GNU make of a PATH, or nothing. The Makefile is written for
// it. On a BSD that is `gmake`, and `make` another program, so each one is asked.
func gnuMake(t *testing.T, path string) string {
	t.Helper()
	for _, name := range []string{"gmake", "make"} {
		for _, file := range lookIn(path, name) {
			cmd := exec.Command(file, "--version")
			cmd.Env = ciCleanEnv(t.TempDir())
			// Another make fails for the option, or says something else.
			if out, err := cmd.Output(); err == nil && strings.HasPrefix(string(out), "GNU Make ") {
				return file
			}
		}
	}
	return ""
}

// hostMake is gnuMake for this host. Without one the caller has nothing to run, which is
// a failure in CI: see ciWeaker.
func hostMake(t *testing.T) string {
	t.Helper()
	found := gnuMake(t, os.Getenv("PATH"))
	if found == "" {
		ciWeaker(t, "this host has no GNU make, so nothing shows how the container suite starts", "install GNU make, as gmake or make")
	}
	return found
}

func TestContainerSuiteFindsGNUMake(t *testing.T) {
	t.Parallel()
	const (
		gnu   = "#!/bin/sh\n[ \"$*\" = --version ] && echo 'GNU Make 4.4.1'\n"
		other = "#!/bin/sh\necho 'make: illegal option -- -' >&2\nexit 2\n"
		named = "#!/bin/sh\necho 'bmake, and not GNU Make 4.4.1'\n"
	)
	for _, c := range []struct {
		name  string
		files map[string]string
		want  string
	}{
		{"make is GNU make", map[string]string{"a/make": gnu}, "a/make"},
		{"gmake beside another make", map[string]string{"a/make": other, "a/gmake": gnu}, "a/gmake"},
		{"gmake behind another make", map[string]string{"a/make": other, "b/gmake": gnu}, "b/gmake"},
		{"gmake is another program", map[string]string{"a/gmake": other, "a/make": gnu}, "a/make"},
		{"the first make is another one", map[string]string{"a/make": named, "b/make": gnu}, "b/make"},
		{"no GNU make", map[string]string{"a/gmake": named, "a/make": other}, ""},
		{"no make", nil, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			for name, content := range c.files {
				ciProgram(t, filepath.Join(dir, name), content)
			}
			want := c.want
			if want != "" {
				want = filepath.Join(dir, want)
			}
			path := filepath.Join(dir, "a") + string(os.PathListSeparator) + filepath.Join(dir, "b")
			if got := gnuMake(t, path); got != want {
				t.Errorf("found %q, want %q", got, want)
			}
		})
	}
}

// checkContainerCI runs test-container of a Makefile, and reads the command line of its
// `docker run`. The recipe finds the stand-ins and containerTools, and nothing else of
// the host: a stand-in that cannot run is an error, and not a call of the real program.
func checkContainerCI(t *testing.T, run containerRun) error {
	t.Helper()
	if line := containerByPath(run.makefile); line != "" {
		return fmt.Errorf("%w: %s", errContainerPath, line)
	}
	const image = "sha256:the-image-of-this-build"
	home, bin := t.TempDir(), t.TempDir()
	asked, file := filepath.Join(home, "asked"), filepath.Join(home, "Makefile")
	if err := os.WriteFile(file, []byte(run.makefile), 0o600); err != nil {
		t.Fatal(err)
	}
	ciProgram(t, filepath.Join(bin, "docker"), containerDocker(image, run.buildx))
	ciProgram(t, filepath.Join(bin, "go"), "#!/bin/sh\necho /gomod\n") // the module cache
	if run.disabled {
		if err := os.Chmod(filepath.Join(bin, "docker"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	caller := cmp.Or(run.path, os.Getenv("PATH"))
	for _, tool := range containerTools {
		found := lookIn(caller, tool)
		if len(found) == 0 {
			t.Fatalf("this host has no %s", tool)
		}
		if err := os.Symlink(found[0], filepath.Join(bin, tool)); err != nil {
			t.Fatal(err)
		}
	}
	path := bin
	if run.behind != "" {
		path += string(os.PathListSeparator) + run.behind
	}
	cmd := exec.Command(run.make, "-C", run.root, "-f", file, "test-container")
	cmd.Env = append(ciCleanEnv(home), "PATH="+path, "ASKED="+asked)
	cmd.Env = append(cmd.Env, run.env...)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("make test-container: %w\n%s", err, out)
	}
	content, err := os.ReadFile(asked)
	if err != nil {
		return fmt.Errorf("nobody asked the stand-in to run a container: %w", err)
	}
	args := strings.Split(string(content), "\n")
	at := slices.Index(args, image)
	if at < 0 {
		t.Fatalf("docker run does not name the image: %q", args)
	}

	var values []string
	for i, arg := range args[:at] {
		if strings.HasPrefix(arg, "--env") || strings.HasPrefix(arg, "-e") && arg != "-e" {
			return fmt.Errorf("%w: this test reads variables as `-e NAME=value` only, not %q", errContainerCI, arg)
		}
		if name, _, _ := strings.Cut(args[i+1], "="); arg == "-e" && name == "CI" {
			values = append(values, args[i+1])
		}
	}
	if !slices.Equal(values, []string{"CI=true"}) {
		return fmt.Errorf("%w: docker run has %q for it", errContainerCI, values)
	}
	if command := args[at+1:]; len(command) < 2 || command[0] != "go" || command[1] != "test" {
		return fmt.Errorf("%w: the command is %q, want go test", errContainerCI, command)
	}
	return nil
}
