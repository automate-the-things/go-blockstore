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

//go:build unix

package guards

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
)

// The tests of this package make the full check only where CI is "true": see
// ciWeaker. `docker run` passes no variable of the caller by itself, so without the
// option the container suite is green with checks left out. This runs the target of the
// Makefile with a docker that does nothing but write down what it is asked to run.
func TestContainerSuiteSetsCI(t *testing.T) {
	t.Parallel()
	root := repoRoot(t)
	source, err := os.ReadFile(filepath.Join(root, "Makefile"))
	if err != nil {
		t.Fatal(err)
	}
	for _, env := range [][]string{nil, {"CI=false"}, {"CI=true"}} {
		if err := checkContainerCI(t, root, string(source), env...); err != nil {
			t.Errorf("a caller with %q: %v", env, err)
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
			if err := checkContainerCI(t, root, broken, "CI=true"); !errors.Is(err, errContainerCI) {
				t.Errorf("%q in place of %q: %v, want %v", m.broken, m.old, err, errContainerCI)
			}
		})
	}
}

var errContainerCI = errors.New("the container suite does not run with CI=true")

// checkContainerCI runs test-container of this Makefile, for a caller with these
// variables, and reads the command line of its `docker run`.
func checkContainerCI(t *testing.T, root, makefile string, env ...string) error {
	t.Helper()
	const image = "sha256:the-image-of-this-build"
	home, bin := t.TempDir(), t.TempDir()
	asked, file := filepath.Join(home, "asked"), filepath.Join(home, "Makefile")
	for path, content := range map[string]string{
		file: makefile,
		filepath.Join(bin, "docker"): `#!/bin/sh
case "$1" in
run) printf '%s\n' "$@" > "$ASKED" ;;
build)
	while [ "$#" -gt 0 ]; do
		if [ "$1" = --iidfile ]; then printf '%s' '` + image + `' > "$2"; fi
		shift
	done ;;
esac
`,
		filepath.Join(bin, "go"): "#!/bin/sh\necho /gomod\n", // the module cache
	} {
		// A process that another test starts just now would have the file open for
		// writing until it runs its program, and Linux runs no file like that.
		syscall.ForkLock.RLock()
		err := os.WriteFile(path, []byte(content), 0o700)
		syscall.ForkLock.RUnlock()
		if err != nil {
			t.Fatal(err)
		}
	}
	cmd := exec.Command("make", "-C", root, "-f", file, "test-container")
	cmd.Env = append(ciCleanEnv(home), "PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"), "ASKED="+asked)
	cmd.Env = append(cmd.Env, env...)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("make test-container: %v\n%s", err, out)
	}
	content, err := os.ReadFile(asked)
	if err != nil {
		t.Fatal(err)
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
