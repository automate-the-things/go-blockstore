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

package local

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/jeremyhahn/go-blockstore/pkg/common"
)

// cannedRunner answers every command with the same output and error.
type cannedRunner struct {
	out string
	err error
}

func (r cannedRunner) Run(context.Context, []byte, string, ...string) ([]byte, error) {
	return []byte(r.out), r.err
}

func cannedProvider(out string, err error) *Provider {
	return &Provider{runner: cannedRunner{out: out, err: err}, volumeGroup: "vg0"}
}

// TestLVMErrorKeepsTheCause: every failed step says what it was doing and still matches the command's *ExitError.
func TestLVMErrorKeepsTheCause(t *testing.T) {
	ctx := context.Background()
	exit := &ExitError{Name: "lvm", Args: []string{"x"}, Code: 5, Stderr: "said no"}

	cases := map[string]struct {
		call func(*Provider) error
		op   string
		ref  string
		text string
	}{
		"list": {
			call: func(p *Provider) error { _, err := p.listLVs(ctx); return err },
			op:   opList, ref: "vg0", text: `listing logical volumes in "vg0"`,
		},
		"extent size": {
			call: func(p *Provider) error { _, err := p.extentSize(ctx); return err },
			op:   opExtentSize, ref: "vg0", text: `reading extent size of "vg0"`,
		},
		"activate": {
			call: func(p *Provider) error { return p.activate(ctx, "data") },
			op:   opActivate, ref: "vg0/data", text: "activating vg0/data",
		},
		"deactivate": {
			call: func(p *Provider) error { return p.deactivate(ctx, "data") },
			op:   opDeactivate, ref: "vg0/data", text: "deactivating vg0/data",
		},
		"add tag": {
			call: func(p *Provider) error { return p.addTag(ctx, "data", "t=1") },
			op:   opTag, ref: "vg0/data", text: `tagging vg0/data with "t=1"`,
		},
		"delete tags": {
			call: func(p *Provider) error { return p.deleteHeaderTags(ctx, "data", []string{"t=1", "t=2"}) },
			op:   opUntag, ref: "vg0/data", text: "removing t=1, t=2 from vg0/data",
		},
		"replace tags": {
			call: func(p *Provider) error { return p.retagLUKSHeader(ctx, "data", []string{"t=1"}, "t=2") },
			op:   opRetag, ref: "vg0/data", text: `recording "t=2" on vg0/data`,
		},
		"create": {
			call: func(p *Provider) error { return p.createLV(ctx, "data", 1) },
			op:   opCreate, ref: "vg0/data", text: "creating vg0/data",
		},
		"remove": {
			call: func(p *Provider) error { return p.removeLV(ctx, "data") },
			op:   opRemove, ref: "vg0/data", text: "removing vg0/data",
		},
		"probe": {
			call: func(p *Provider) error { _, err := p.probeFSType(ctx, "/dev/vg0/data"); return err },
			op:   opProbe, ref: "/dev/vg0/data", text: "probing /dev/vg0/data",
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			err := tc.call(cannedProvider("", exit))

			var step *LVMError
			if !errors.As(err, &step) {
				t.Fatalf("error = %T %v, want *LVMError", err, err)
			}
			if step.Op != tc.op || step.Ref != tc.ref {
				t.Errorf("Op, Ref = %q, %q, want %q, %q", step.Op, step.Ref, tc.op, tc.ref)
			}
			if want := "go-blockstore/local: " + tc.text + ": " + exit.Error(); err.Error() != want {
				t.Errorf("text = %q, want %q", err.Error(), want)
			}
			if got, ok := asExitError(err); !ok || got != exit {
				t.Errorf("asExitError = %v, %v, want the command's own error", got, ok)
			}

			// A command that did not run at all keeps its cause too.
			if err := tc.call(cannedProvider("", context.Canceled)); !errors.Is(err, context.Canceled) {
				t.Errorf("error = %v, want it to match context.Canceled", err)
			}
		})
	}
}

// TestLVMReportErrorNamesTheFault: each unusable report keeps its text and the cause it matched.
func TestLVMReportErrorNamesTheFault(t *testing.T) {
	ctx := context.Background()
	list := func(p *Provider) error { _, err := p.listLVs(ctx); return err }
	extent := func(p *Provider) error { _, err := p.extentSize(ctx); return err }
	probe := func(p *Provider) error { _, err := p.probeFSType(ctx, "/dev/vg0/data"); return err }
	lv := func(columns string) string {
		return `{"report":[{"lv":[{"lv_name":"data",` + columns + `}]}]}`
	}

	cases := map[string]struct {
		call   func(*Provider) error
		out    string
		field  string
		values []string
		ref    string
		cause  error
		syntax bool
		text   string
	}{
		"lvs not JSON": {
			call: list, out: "x", ref: "vg0", syntax: true,
			text: "parsing lvs report: invalid character 'x' looking for beginning of value",
		},
		"vgs not JSON": {
			call: extent, out: "x", ref: "vg0", syntax: true,
			text: "parsing vgs report: invalid character 'x' looking for beginning of value",
		},
		"empty size": {
			call: list, out: lv(`"lv_size":""`),
			field: fieldSize, values: []string{""}, ref: "vg0/data", cause: errNumberEmpty,
			text: `lvs reported lv_size "" for vg0/data: value is empty`,
		},
		"malformed size": {
			call: list, out: lv(`"lv_size":"big"`),
			field: fieldSize, values: []string{"big"}, ref: "vg0/data", cause: errNumberMalformed,
			text: `lvs reported lv_size "big" for vg0/data: not a number`,
		},
		"size not finite": {
			call: list, out: lv(`"lv_size":"NaN"`),
			field: fieldSize, values: []string{"NaN"}, ref: "vg0/data", cause: errNumberNotFinite,
			text: `lvs reported lv_size "NaN" for vg0/data: not finite`,
		},
		"size too large": {
			call: list, out: lv(`"lv_size":"9223372036854775808"`),
			field: fieldSize, values: []string{"9223372036854775808"}, ref: "vg0/data", cause: errNumberTooLarge,
			text: `lvs reported lv_size "9223372036854775808" for vg0/data: too large to represent as a byte count`,
		},
		"negative percent": {
			call: list, out: lv(`"lv_size":"1","data_percent":"-1"`),
			field: fieldDataPercent, values: []string{"-1"}, ref: "vg0/data", cause: errNumberNegative,
			text: `lvs reported data_percent "-1" for vg0/data: negative`,
		},
		"percent above 100": {
			call: list, out: lv(`"lv_size":"1","data_percent":"101"`),
			field: fieldDataPercent, values: []string{"101"}, ref: "vg0/data", cause: errPercentTooLarge,
			text: `lvs reported data_percent "101" for vg0/data: above 100`,
		},
		"no percent": {
			call: list, out: lv(`"lv_size":"1","lv_attr":"swi-a-s---","origin":"o"`),
			field: fieldDataPercent, ref: "vg0/data",
			text: "lvs reported no data_percent for active snapshot vg0/data",
		},
		"malformed origin size": {
			call: list, out: lv(`"lv_size":"1","origin":"o","origin_size":"big"`),
			field: fieldOriginSize, values: []string{"big"}, ref: "vg0/data", cause: errNumberMalformed,
			text: `lvs reported origin_size "big" for vg0/data: not a number`,
		},
		"no origin size": {
			call: list, out: lv(`"lv_size":"1","origin":"o"`),
			field: fieldOriginSize, ref: "vg0/data",
			text: "lvs reported no origin_size for snapshot vg0/data",
		},
		"no extent size": {
			call: extent, out: `{"report":[{"vg":[]}]}`,
			field: fieldExtentSize, ref: "vg0",
			text: `vgs reported no extent size for "vg0"`,
		},
		"no TYPE": {
			call: probe, out: "DEVNAME=/dev/vg0/data\n",
			field: fieldType, ref: "/dev/vg0/data",
			text: "blkid identified /dev/vg0/data but reported no TYPE",
		},
		"two TYPEs": {
			call: probe, out: "TYPE=ext4\nTYPE=xfs\n",
			field: fieldType, values: []string{"ext4", "xfs"}, ref: "/dev/vg0/data",
			text: "blkid reported 2 TYPE values for /dev/vg0/data: ext4, xfs",
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			err := tc.call(cannedProvider(tc.out, nil))

			var report *LVMReportError
			if !errors.As(err, &report) {
				t.Fatalf("error = %T %v, want *LVMReportError", err, err)
			}
			if report.Field != tc.field || report.Ref != tc.ref ||
				strings.Join(report.Values, "|") != strings.Join(tc.values, "|") || len(report.Values) != len(tc.values) {
				t.Errorf("Field, Values, Ref = %q, %q, %q, want %q, %q, %q",
					report.Field, report.Values, report.Ref, tc.field, tc.values, tc.ref)
			}
			if want := "go-blockstore/local: " + tc.text; err.Error() != want {
				t.Errorf("text = %q, want %q", err.Error(), want)
			}

			var syntax *json.SyntaxError
			if got := errors.As(err, &syntax); got != tc.syntax {
				t.Errorf("matches *json.SyntaxError = %v, want %v", got, tc.syntax)
			}
			if !tc.syntax && !errors.Is(report.Err, tc.cause) {
				t.Errorf("cause = %v, want %v", report.Err, tc.cause)
			}
			if _, ok := asExitError(err); ok {
				t.Error("a report from a command that succeeded matches *ExitError")
			}
		})
	}
}

// TestTagErrorNamesTheTags: an unreadable tag keeps its text, and only an ownership record matches errUnreadableOwnerTag.
func TestTagErrorNamesTheTags(t *testing.T) {
	header := func(l lvInfo) error { _, _, err := l.luksHeaderFromTags(); return err }
	owner := func(l lvInfo) error { _, _, err := l.mappingOwner(); return err }

	cases := map[string]struct {
		read  func(lvInfo) error
		tags  []string
		owner bool
		text  string
	}{
		"header not a number": {
			read: header, tags: []string{encryptedTagPrefix + "big"},
			text: `tag "` + encryptedTagPrefix + `big" does not record a number`,
		},
		"header not positive": {
			read: header, tags: []string{encryptedTagPrefix + "-5"},
			text: `tag "` + encryptedTagPrefix + `-5" records a header of -5 bytes`,
		},
		"two headers": {
			read: header, tags: []string{encryptedTagPrefix + "1", encryptedTagPrefix + "2"},
			text: "the volume carries 2 disagreeing header tags: " +
				encryptedTagPrefix + "1, " + encryptedTagPrefix + "2",
		},
		"owner without a boot": {
			read: owner, tags: []string{unlockedByTagPrefix + "node-a"}, owner: true,
			text: errUnreadableOwnerTag.Error() + `: "` + unlockedByTagPrefix + `node-a"`,
		},
		"two owners": {
			read: owner, tags: []string{unlockedByTagPrefix + "a:1", unlockedByTagPrefix + "b:2"}, owner: true,
			text: errUnreadableOwnerTag.Error() + ": the volume carries 2 of them: " +
				unlockedByTagPrefix + "a:1, " + unlockedByTagPrefix + "b:2",
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			err := tc.read(lvInfo{Tags: append([]string{"other"}, tc.tags...)})

			var tag *TagError
			if !errors.As(err, &tag) {
				t.Fatalf("error = %T %v, want *TagError", err, err)
			}
			if got, want := strings.Join(tag.Tags, "|"), strings.Join(tc.tags, "|"); got != want {
				t.Errorf("Tags = %q, want %q", got, want)
			}
			if err.Error() != tc.text {
				t.Errorf("text = %q, want %q", err.Error(), tc.text)
			}
			if got := errors.Is(err, errUnreadableOwnerTag); got != tc.owner {
				t.Errorf("matches errUnreadableOwnerTag = %v, want %v", got, tc.owner)
			}
		})
	}
}

// TestTagValueErrorNamesTheValue: only an identifier the caller supplied is an invalid argument.
func TestTagValueErrorNamesTheValue(t *testing.T) {
	p := &Provider{nodeID: "node a", bootID: func() (string, error) { return "boot-1", nil }}
	_, nodeErr := p.owner()

	cases := map[string]struct {
		err     error
		value   string
		invalid bool
		text    string
	}{
		"node ID": {
			err: nodeErr, value: "node a", invalid: true,
			text: common.ErrInvalidArgument.Error() + `: node ID "node a" cannot be recorded on a volume, ` +
				"so a mapping made here could not be attributed to it",
		},
		"boot ID": {
			err: &TagValueError{Source: bootIDPath, Value: "a b"}, value: "a b",
			text: "go-blockstore/local: " + bootIDPath + ` holds "a b", which cannot be recorded`,
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			var value *TagValueError
			if !errors.As(tc.err, &value) {
				t.Fatalf("error = %T %v, want *TagValueError", tc.err, tc.err)
			}
			if value.Value != tc.value {
				t.Errorf("Value = %q, want %q", value.Value, tc.value)
			}
			if tc.err.Error() != tc.text {
				t.Errorf("text = %q, want %q", tc.err.Error(), tc.text)
			}
			if got := errors.Is(tc.err, common.ErrInvalidArgument); got != tc.invalid {
				t.Errorf("matches ErrInvalidArgument = %v, want %v", got, tc.invalid)
			}
		})
	}
}
