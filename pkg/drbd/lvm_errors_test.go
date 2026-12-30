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
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"reflect"
	"strconv"
	"testing"

	"github.com/jeremyhahn/go-blockstore/pkg/common"
)

// TestLVMErrorMessagesAndCauses: every step keeps its wording, and one cause or two stay reachable.
func TestLVMErrorMessagesAndCauses(t *testing.T) {
	plain := &CommandError{Cmd: binLVS, ExitCode: 5, Stderr: "no such group", Err: fs.ErrPermission}
	joined := errors.Join(common.ErrNotFound, plain)

	for _, tc := range []struct {
		err  LVMError
		want string
	}{
		{LVMError{Op: opListLVs, Ref: "v\"g"}, `listing logical volumes in "v\"g": `},
		{LVMError{Op: opActivateLV, Ref: "vg0/vol1"}, `activating vg0/vol1: `},
		{LVMError{Op: opDeactivateLV, Ref: "vg0/vol1"}, `deactivating vg0/vol1: `},
		{LVMError{Op: opCreateLV, Ref: "vg0/vol1"}, `creating logical volume "vg0/vol1": `},
		{LVMError{Op: opSnapshotLV, Ref: "vg0/vol1", Snapshot: "vol1.snap.s"}, `snapshotting logical volume "vg0/vol1" as "vol1.snap.s": `},
		{LVMError{Op: opRemoveLV, Ref: "vg0/vol1"}, `removing logical volume "vg0/vol1": `},
		{LVMError{Op: opExtendLV, Ref: "vg0/vol1"}, `extending logical volume "vg0/vol1": `},
	} {
		t.Run(tc.err.Op, func(t *testing.T) {
			for _, c := range []struct {
				cause    error
				notFound bool
			}{{plain, false}, {joined, true}} {
				err := tc.err
				err.Err = c.cause
				if got, want := err.Error(), tc.want+c.cause.Error(); got != want {
					t.Errorf("Error() = %q, want %q", got, want)
				}
				if got := errors.Is(&err, common.ErrNotFound); got != c.notFound {
					t.Errorf("errors.Is(%v, common.ErrNotFound) = %t, want %t", &err, got, c.notFound)
				}
				var cmdErr *CommandError
				if !errors.As(&err, &cmdErr) || cmdErr != plain {
					t.Errorf("errors.As(%v, *CommandError) = %v, want the cause", &err, cmdErr)
				}
			}
		})
	}
}

// TestLVMReportErrorMessagesAndCauses: every fault keeps its wording, and its cause, when it has one, stays reachable.
func TestLVMReportErrorMessagesAndCauses(t *testing.T) {
	numErr := &strconv.NumError{Func: "ParseFloat", Num: "x", Err: strconv.ErrSyntax}
	jsonErr := &json.UnmarshalTypeError{Value: "number", Type: reflect.TypeFor[[]lvEntry](), Field: "report"}

	for _, tc := range []struct {
		name string
		err  *LVMReportError
		want string

		number, joined, document bool
	}{
		{
			name: "missing field",
			err:  &LVMReportError{Field: fieldDataPercent, Ref: "vg0/s"},
			want: "lvs reported no data_percent for active snapshot vg0/s",
		},
		{
			name:   "refused value",
			err:    &LVMReportError{Field: fieldDataPercent, Value: " x\" ", Ref: "vg0/s", Err: numErr},
			want:   `lvs reported data_percent " x\" " for vg0/s: ` + numErr.Error(),
			number: true,
		},
		{
			name:   "empty value with a cause",
			err:    &LVMReportError{Field: fieldDataPercent, Ref: "vg0/s", Err: numErr},
			want:   `lvs reported data_percent "" for vg0/s: ` + numErr.Error(),
			number: true,
		},
		{
			name:   "two causes",
			err:    &LVMReportError{Field: fieldDataPercent, Value: "x", Ref: "vg0/s", Err: errors.Join(common.ErrNotFound, numErr)},
			want:   `lvs reported data_percent "x" for vg0/s: ` + errors.Join(common.ErrNotFound, numErr).Error(),
			number: true,
			joined: true,
		},
		{
			name:     "report not parsed",
			err:      &LVMReportError{Ref: "vg0", Err: jsonErr},
			want:     `parsing lvs report for "vg0": ` + jsonErr.Error(),
			document: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.err.Error(); got != tc.want {
				t.Errorf("Error() = %q, want %q", got, tc.want)
			}
			if got := errors.Is(tc.err, strconv.ErrSyntax); got != tc.number {
				t.Errorf("errors.Is(strconv.ErrSyntax) = %t, want %t", got, tc.number)
			}
			var gotNum *strconv.NumError
			if got := errors.As(tc.err, &gotNum); got != tc.number {
				t.Errorf("errors.As(*strconv.NumError) = %t, want %t", got, tc.number)
			}
			if got := errors.Is(tc.err, common.ErrNotFound); got != tc.joined {
				t.Errorf("errors.Is(common.ErrNotFound) = %t, want %t", got, tc.joined)
			}
			var gotJSON *json.UnmarshalTypeError
			if got := errors.As(tc.err, &gotJSON); got != tc.document {
				t.Errorf("errors.As(*json.UnmarshalTypeError) = %t, want %t", got, tc.document)
			}
		})
	}
}

// TestLVMErrorFromEachStep fails the command of each step and checks the error it returns.
func TestLVMErrorFromEachStep(t *testing.T) {
	const ref = testVG + "/vol1"
	ctx := context.Background()

	for _, tc := range []struct {
		argv []string
		run  func(p *Provider) error
		want LVMError
	}{
		{
			[]string{binLVS, "--reportformat", "json", "--units", "b", "--nosuffix", "-o", lvsFields, testVG},
			func(p *Provider) error { _, err := p.lvs(ctx); return err },
			LVMError{Op: opListLVs, Ref: testVG},
		},
		{
			[]string{binLVChange, "--activate", "y", "--yes", ref},
			func(p *Provider) error { return p.lvActivate(ctx, "vol1") },
			LVMError{Op: opActivateLV, Ref: ref},
		},
		{
			[]string{binLVChange, "--activate", "n", "--yes", ref},
			func(p *Provider) error { return p.lvDeactivate(ctx, "vol1") },
			LVMError{Op: opDeactivateLV, Ref: ref},
		},
		{
			[]string{binLVCreate, "--yes", "--name", "vol1", "--size", "4096b", testVG},
			func(p *Provider) error { return p.lvCreate(ctx, "vol1", 4096) },
			LVMError{Op: opCreateLV, Ref: ref},
		},
		{
			[]string{binLVCreate, "--yes", "--snapshot", "--name", "vol1.snap.s", "--extents", "25%ORIGIN", ref},
			func(p *Provider) error {
				p.cfg.SnapshotSizePercent = 25
				return p.lvCreateSnapshot(ctx, "vol1", "vol1.snap.s")
			},
			LVMError{Op: opSnapshotLV, Ref: ref, Snapshot: "vol1.snap.s"},
		},
		{
			[]string{binLVRemove, "--force", ref},
			func(p *Provider) error { return p.lvRemove(ctx, "vol1") },
			LVMError{Op: opRemoveLV, Ref: ref},
		},
		{
			[]string{binLVExtend, "--size", "4096b", ref},
			func(p *Provider) error { return p.lvExtend(ctx, "vol1", 4096) },
			LVMError{Op: opExtendLV, Ref: ref},
		},
	} {
		t.Run(tc.want.Op, func(t *testing.T) {
			p, r := newTestProvider(t)
			r.on(tc.argv[0], tc.argv[1:]...).fails(5, "refused by the test")

			err := tc.run(p)
			var got *LVMError
			if !errors.As(err, &got) {
				t.Fatalf("error = %v (%T), want an *LVMError", err, err)
			}
			if got.Op != tc.want.Op || got.Ref != tc.want.Ref || got.Snapshot != tc.want.Snapshot {
				t.Errorf("error fields = %+v, want %+v", *got, tc.want)
			}
			var cmdErr *CommandError
			if !errors.As(err, &cmdErr) || cmdErr.ExitCode != 5 {
				t.Errorf("errors.As(%v, *CommandError) = %+v, want the failed command", err, cmdErr)
			}
		})
	}
}

// TestLVMReportErrorFromEachFault feeds lvs output that cannot be used and checks the error's fields.
func TestLVMReportErrorFromEachFault(t *testing.T) {
	percent := func(value string) func(*testing.T) error {
		return func(*testing.T) error {
			e := lvEntry{Name: "s", VG: testVG, Origin: "vol1", Attr: attrActiveSnapshot, DataPercent: value}
			_, err := e.usedBytes()
			return err
		}
	}
	report := func(out string) func(*testing.T) error {
		return func(t *testing.T) error {
			p, r := newTestProvider(t)
			r.scriptLVS(out)
			_, err := p.lvs(context.Background())
			return err
		}
	}
	isSyntax := func(err error) bool { var e *json.SyntaxError; return errors.As(err, &e) }
	isType := func(err error) bool { var e *json.UnmarshalTypeError; return errors.As(err, &e) }

	for _, tc := range []struct {
		name  string
		run   func(*testing.T) error
		want  LVMReportError
		cause func(error) bool
	}{
		{"no percentage", percent(""), LVMReportError{Field: fieldDataPercent, Ref: testVG + "/s"}, nil},
		{"unreadable percentage", percent(" x "), LVMReportError{Field: fieldDataPercent, Value: " x ", Ref: testVG + "/s"},
			func(err error) bool { return errors.Unwrap(err) != nil }},
		{"not json", report("{"), LVMReportError{Ref: testVG}, isSyntax},
		{"wrong shape", report(`{"report":1}`), LVMReportError{Ref: testVG}, isType},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.run(t)
			var got *LVMReportError
			if !errors.As(err, &got) {
				t.Fatalf("error = %v (%T), want an *LVMReportError", err, err)
			}
			if got.Field != tc.want.Field || got.Value != tc.want.Value || got.Ref != tc.want.Ref {
				t.Errorf("error fields = %+v, want %+v", *got, tc.want)
			}
			if tc.cause == nil {
				if got.Err != nil {
					t.Errorf("cause = %v, want none", got.Err)
				}
			} else if !tc.cause(err) {
				t.Errorf("error %v does not reach its cause", err)
			}
		})
	}
}

// TestLVMPercentCauses: a percentage that is no number keeps its wording and reaches what strconv said of it.
func TestLVMPercentCauses(t *testing.T) {
	for _, tc := range []struct {
		name, value   string
		cause, absent error
	}{
		{"syntax", " lots ", strconv.ErrSyntax, strconv.ErrRange},
		{"range", "1e999", strconv.ErrRange, strconv.ErrSyntax},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := lvEntry{Name: "s", VG: testVG, Origin: "vol1", Attr: attrActiveSnapshot, DataPercent: tc.value}
			_, err := e.usedBytes()
			if err == nil {
				t.Fatalf("usedBytes(data_percent=%q) returned no error", tc.value)
			}
			want := "lvs reported data_percent " + strconv.Quote(tc.value) + " for " + testVG + "/s: not a number"
			if got := err.Error(); got != want {
				t.Errorf("Error() = %q, want %q", got, want)
			}
			if !errors.Is(err, tc.cause) {
				t.Errorf("errors.Is(%v, %v) = false, want true", err, tc.cause)
			}
			if errors.Is(err, tc.absent) {
				t.Errorf("errors.Is(%v, %v) = true, want false", err, tc.absent)
			}
		})
	}
}

// TestParseSnapshotIDRefusals: an ID that cannot be read is an ArgumentError with the wording it always had.
func TestParseSnapshotIDRefusals(t *testing.T) {
	p, _ := newTestProvider(t)

	for _, tc := range []struct{ id, want string }{
		{"vol1", `snapshot id "vol1" must be "<vg>/<lv>"`},
		{"other/vol1.snap.s", `snapshot id "other/vol1.snap.s" names volume group "other", this provider manages "vg0"`},
		{"vg0/vol1", `snapshot id "vg0/vol1" is not in "<vg>/<volume>.snap.<name>" form`},
	} {
		t.Run(tc.id, func(t *testing.T) {
			_, _, err := p.parseSnapshotID(tc.id)
			if !errors.Is(err, common.ErrInvalidArgument) {
				t.Fatalf("error = %v, want common.ErrInvalidArgument", err)
			}
			var argErr *common.ArgumentError
			if !errors.As(err, &argErr) || argErr.Name != argSnapshotID {
				t.Errorf("error = %#v, want an ArgumentError for %q", err, argSnapshotID)
			}
			if got, want := err.Error(), common.ErrInvalidArgument.Error()+": "+tc.want; got != want {
				t.Errorf("Error() = %q, want %q", got, want)
			}
		})
	}
}

// TestParseStatusError: a status document that is not valid is a VolumeError that names no volume.
func TestParseStatusError(t *testing.T) {
	_, err := parseStatus([]byte("{"))

	var volErr *VolumeError
	if !errors.As(err, &volErr) || volErr.Op != opParseStatus || volErr.Volume != "" {
		t.Fatalf("error = %#v, want a VolumeError for the whole document", err)
	}
	var syntaxErr *json.SyntaxError
	if !errors.As(err, &syntaxErr) {
		t.Fatalf("errors.As(%v, *json.SyntaxError) = false", err)
	}
	if got, want := err.Error(), "parsing drbdsetup status --json: "+syntaxErr.Error(); got != want {
		t.Errorf("Error() = %q, want %q", got, want)
	}
}
