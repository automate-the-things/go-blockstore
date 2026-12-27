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

//go:build drbd

package drbd

import (
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"text/template"
	"time"

	"github.com/jeremyhahn/go-blockstore/internal/luks"
	"github.com/jeremyhahn/go-blockstore/pkg/common"
)

// TestStateErrorMessagesAndCauses: every operation keeps its wording, and its cause stays reachable.
func TestStateErrorMessagesAndCauses(t *testing.T) {
	plain := &fs.PathError{Op: "open", Path: "/x", Err: fs.ErrPermission}
	joined := errors.Join(common.ErrNotFound, plain)

	for _, tc := range []struct {
		err  *StateError
		want string
	}{
		{&StateError{Op: opRender, Volume: "v\"1"}, `rendering resource "v\"1": `},
		{&StateError{Op: opFind, Volume: "v1"}, `volume "v1": `},
		{&StateError{Op: opLoad, Volume: "v1"}, `volume "v1" is still being provisioned: `},
		{&StateError{Op: opRead, Volume: "v1"}, `reading state for volume "v1": `},
		{&StateError{Op: opParse, Volume: "v1"}, `parsing state for volume "v1": `},
		{&StateError{Op: opEncode, Volume: "v1"}, `encoding state for volume "v1": `},
		{&StateError{Op: opScan, Volume: "v1"}, `state record for "v1" is unreadable, so allocation cannot tell what is already in use: `},
		{&StateError{Op: opList, Path: "/s"}, `listing state directory "/s": `},
		{&StateError{Op: opCreateTemp, Path: "/s"}, `creating temporary file in "/s": `},
		{&StateError{Op: opSetMode, Path: "/s/f"}, `setting mode on "/s/f": `},
		{&StateError{Op: opSync, Path: "/s/f"}, `syncing "/s/f": `},
		{&StateError{Op: opClose, Path: "/s/f"}, `closing "/s/f": `},
		{&StateError{Op: opInstall, Path: "/s/f"}, `installing "/s/f": `},
		{&StateError{Op: opSyncDir, Path: "/s/f"}, `syncing directory "/s" after installing "/s/f": `},
	} {
		t.Run(tc.err.Op, func(t *testing.T) {
			for _, c := range []struct {
				cause    error
				notFound bool
			}{{plain, false}, {joined, true}} {
				tc.err.Err = c.cause
				if got, want := tc.err.Error(), tc.want+c.cause.Error(); got != want {
					t.Errorf("Error() = %q, want %q", got, want)
				}
				if !errors.Is(tc.err, fs.ErrPermission) {
					t.Errorf("errors.Is(%v, fs.ErrPermission) = false", tc.err)
				}
				if got, want := errors.Is(tc.err, common.ErrNotFound), c.notFound; got != want {
					t.Errorf("errors.Is(%v, common.ErrNotFound) = %t, want %t", tc.err, got, want)
				}
				var pathErr *fs.PathError
				if !errors.As(tc.err, &pathErr) || pathErr != plain {
					t.Errorf("errors.As(%v, *fs.PathError) = %v, want the cause", tc.err, pathErr)
				}
			}
		})
	}
}

// TestStateErrorFromEachFailure drives the failures that can be arranged and checks the type, its fields and its cause.
func TestStateErrorFromEachFailure(t *testing.T) {
	isNotFound := func(err error) bool { return errors.Is(err, common.ErrNotFound) }
	asPathError := func(err error) bool { var e *fs.PathError; return errors.As(err, &e) }
	errSync := errors.New("simulated fsync failure")

	// putRecord writes raw bytes as vol1's record.
	putRecord := func(t *testing.T, p *Provider, data string) {
		t.Helper()
		if err := os.WriteFile(p.metaPath("vol1"), []byte(data), 0o600); err != nil {
			t.Fatalf("writing record: %v", err)
		}
	}

	for _, tc := range []struct {
		name string

		// run provokes the failure in dir, an empty directory, and returns it
		// with the path the error must name, empty for a volume.
		run func(t *testing.T, p *Provider, dir string) (path string, err error)

		op    string
		cause func(error) bool
	}{
		{"missing volume", func(_ *testing.T, p *Provider, _ string) (string, error) {
			_, err := p.loadMeta("vol1")
			return "", err
		}, opFind, isNotFound},
		{"unfinished volume", func(t *testing.T, p *Provider, _ string) (string, error) {
			if err := p.writeMeta(&resourceMeta{Name: "vol1", LV: "vol1", VG: testVG, Incomplete: true}); err != nil {
				t.Fatalf("writeMeta: %v", err)
			}
			_, err := p.loadMeta("vol1")
			return "", err
		}, opLoad, isNotFound},
		{"unreadable record", func(t *testing.T, p *Provider, _ string) (string, error) {
			if err := os.Mkdir(p.metaPath("vol1"), 0o700); err != nil {
				t.Fatalf("Mkdir: %v", err)
			}
			_, err := p.loadMeta("vol1")
			return "", err
		}, opRead, func(err error) bool { return asPathError(err) && !isNotFound(err) }},
		{"corrupt record", func(t *testing.T, p *Provider, _ string) (string, error) {
			putRecord(t, p, "{not json")
			_, err := p.loadMeta("vol1")
			return "", err
		}, opParse, func(err error) bool { var e *json.SyntaxError; return errors.As(err, &e) }},
		{"corrupt record in a listing", func(t *testing.T, p *Provider, _ string) (string, error) {
			putRecord(t, p, "{not json")
			_, err := p.listMeta()
			return "", err
		}, opScan, func(err error) bool { var e *json.SyntaxError; return errors.As(err, &e) }},
		{"state directory is a file", func(t *testing.T, p *Provider, dir string) (string, error) {
			p.cfg.StateDir = filepath.Join(dir, "file")
			if err := os.WriteFile(p.cfg.StateDir, nil, 0o600); err != nil {
				t.Fatalf("WriteFile: %v", err)
			}
			_, err := p.listMeta()
			return p.cfg.StateDir, err
		}, opList, func(err error) bool { return err != nil }},
		{"record that cannot be encoded", func(_ *testing.T, p *Provider, _ string) (string, error) {
			return "", p.writeMeta(&resourceMeta{Name: "vol1", CreatedAt: time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC)})
		}, opEncode, func(err error) bool { var e *json.MarshalerError; return errors.As(err, &e) }},
		{"template failure", func(t *testing.T, p *Provider, _ string) (string, error) {
			restore := resourceTemplate
			t.Cleanup(func() { resourceTemplate = restore })
			resourceTemplate = template.New("empty")
			_, err := renderToFile(t, p, &resourceMeta{Name: "vol1", LV: "vol1", VG: testVG, Port: 7789})
			return "", err
		}, opRender, func(err error) bool { return err != nil }},
		{"no directory for the temporary", func(_ *testing.T, _ *Provider, dir string) (string, error) {
			absent := filepath.Join(dir, "absent")
			return absent, writeFileAtomic(filepath.Join(absent, "f"), nil, 0o600)
		}, opCreateTemp, func(err error) bool { return errors.Is(err, fs.ErrNotExist) }},
		{"file closed early", func(_ *testing.T, _ *Provider, dir string) (string, error) {
			var tmp string
			err := writeFileAtomicFunc(filepath.Join(dir, "f"), 0o600, func(w io.Writer) error {
				f := w.(*os.File)
				tmp = f.Name()
				return f.Close()
			})
			return tmp, err
		}, opSetMode, func(err error) bool { return errors.Is(err, fs.ErrClosed) }},
		{"destination is a directory", func(t *testing.T, _ *Provider, dir string) (string, error) {
			path := filepath.Join(dir, "f")
			if err := os.Mkdir(path, 0o700); err != nil {
				t.Fatalf("Mkdir: %v", err)
			}
			return path, writeFileAtomic(path, nil, 0o600)
		}, opInstall, func(err error) bool { var e *os.LinkError; return errors.As(err, &e) }},
		{"directory sync", func(t *testing.T, _ *Provider, dir string) (string, error) {
			fakeSyncDir(t, func(string) error { return errSync })
			path := filepath.Join(dir, "f")
			return path, writeFileAtomic(path, nil, 0o600)
		}, opSyncDir, func(err error) bool { return errors.Is(err, errSync) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, _ := newTestProvider(t)
			path, err := tc.run(t, p, t.TempDir())

			var stateErr *StateError
			if !errors.As(err, &stateErr) {
				t.Fatalf("error = %v (%T), want a *StateError", err, err)
			}
			wantVolume := ""
			if path == "" {
				wantVolume = "vol1"
			}
			if stateErr.Op != tc.op || stateErr.Volume != wantVolume || stateErr.Path != path {
				t.Errorf("StateError = {%q %q %q}, want {%q %q %q}",
					stateErr.Op, stateErr.Volume, stateErr.Path, tc.op, wantVolume, path)
			}
			if !tc.cause(stateErr.Err) || !tc.cause(err) {
				t.Errorf("the cause is not reachable through %v", err)
			}
		})
	}
}

// TestStateValueErrors covers the types that wrap nothing: errors.As finds each
// with its fields, directly and through a StateError, and errors.Is matches no sentinel.
func TestStateValueErrors(t *testing.T) {
	const remedy = "point the provider at the recorded group or remove the record by hand"
	p, _ := newTestProvider(t)
	if err := p.writeMeta(&resourceMeta{Name: "vol1", LV: "vol1", VG: "other"}); err != nil {
		t.Fatalf("writeMeta: %v", err)
	}
	_, groupErr := p.loadMeta("vol1")
	_, listErr := p.listMeta()
	_, _, minorErr := allocate([]resourceMeta{{Minor: maxMinor, Port: 1}}, maxMinor, 1)
	_, _, portErr := allocate([]resourceMeta{{Minor: 0, Port: maxPort}}, 0, maxPort)
	_, sizeErr := usableBytes(4096, true)

	isGroup := func(err error) bool {
		var e *VolumeGroupError
		return errors.As(err, &e) && *e == VolumeGroupError{
			Path: p.metaPath("vol1"), Recorded: "other", Configured: testVG, Remedy: remedy,
		}
	}
	isExhausted := func(want ExhaustedError) func(error) bool {
		return func(err error) bool {
			var e *ExhaustedError
			return errors.As(err, &e) && *e == want
		}
	}
	groupText := "drbd: state record " + p.metaPath("vol1") + ` names volume group "other", not the configured "` + testVG + `"`

	for _, tc := range []struct {
		name string
		err  error
		is   func(error) bool
		want string
	}{
		{"volume group", groupErr, isGroup, groupText},
		{"volume group in a listing", listErr, isGroup,
			`state record for "vol1" is unreadable, so allocation cannot tell what is already in use: ` + groupText},
		{"minor", minorErr, isExhausted(ExhaustedError{Resource: "device minor", Base: maxMinor}),
			"no free device minor at or above 1048575"},
		{"port", portErr, isExhausted(ExhaustedError{Resource: "replication port", Base: maxPort}),
			"no free replication port at or above 65535"},
		{"device size", sizeErr, func(err error) bool {
			var e *DeviceSizeError
			return errors.As(err, &e) && *e == DeviceSizeError{DeviceBytes: 4096, HeaderBytes: luks.HeaderBytes}
		}, "drbd: device of 4096 bytes has no room after its 16777216-byte LUKS2 header"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.err == nil {
				t.Fatal("no error")
			}
			if !tc.is(tc.err) {
				t.Errorf("errors.As does not find the typed error with its fields in %v (%T)", tc.err, tc.err)
			}
			if got := tc.err.Error(); got != tc.want {
				t.Errorf("Error() = %q, want %q", got, tc.want)
			}
			if strings.Contains(tc.err.Error(), remedy) {
				t.Errorf("the message carries the remedy: %v", tc.err)
			}
			for _, sentinel := range []error{common.ErrNotFound, common.ErrInvalidArgument} {
				if errors.Is(tc.err, sentinel) {
					t.Errorf("errors.Is(%v, %v) = true, want false", tc.err, sentinel)
				}
			}
		})
	}
}
