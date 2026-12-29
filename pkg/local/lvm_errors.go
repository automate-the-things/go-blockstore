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
	"errors"
	"strconv"
	"strings"
)

// errPrefix starts the text of every error that names a failed step or report.
const errPrefix = "go-blockstore/local: "

// The reasons a reported number is refused.
var (
	errNumberEmpty     = errors.New("value is empty")
	errNumberMalformed = errors.New("not a number")
	errNumberNotFinite = errors.New("not finite")
	errNumberNegative  = errors.New("negative")
	errNumberTooLarge  = errors.New("too large to represent as a byte count")

	// errPercentTooLarge refuses a percentage that is a valid number.
	errPercentTooLarge = errors.New("above 100")
)

// ErrDeviceHasSignatures reports a device that is not empty although blkid finds no type on it, such as one
// with the signatures of two filesystems. What it holds has to be settled by hand: "wipefs --no-act" lists it.
var ErrDeviceHasSignatures = errors.New("the device carries signatures that blkid gives no type for")

// The values of LVMError.Op.
const (
	opList       = "listing logical volumes in"
	opExtentSize = "reading extent size of"
	opActivate   = "activating"
	opDeactivate = "deactivating"
	opTag        = "tagging"
	opUntag      = "untagging"
	opRetag      = "recording"
	opCreate     = "creating"
	opRemove     = "removing"
	opProbe      = "probing"
	opRead       = "reading"
)

// LVMError reports a step on a volume or volume group that failed.
type LVMError struct {
	// Op is the step that failed, in the words of what it was doing.
	Op string

	// Ref is what the step worked on: a "vg/lv" reference, a volume group, or
	// the path of a device or file.
	Ref string

	// Tags are the LVM tags the step was adding or removing. Empty for a step
	// that changes no tag.
	Tags []string

	// Err is the underlying failure.
	Err error
}

func (e *LVMError) Error() string {
	tags := strings.Join(e.Tags, ", ")

	var step string
	switch e.Op {
	case opList, opExtentSize:
		step = e.Op + " " + strconv.Quote(e.Ref)
	case opTag:
		step = e.Op + " " + e.Ref + " with " + strconv.Quote(tags)
	case opUntag:
		step = "removing " + tags + " from " + e.Ref
	case opRetag:
		step = e.Op + " " + strconv.Quote(tags) + " on " + e.Ref
	default:
		step = e.Op + " " + e.Ref
	}
	return errPrefix + step + ": " + e.Err.Error()
}

func (e *LVMError) Unwrap() error { return e.Err }

// The values of LVMReportError.Tool.
const (
	toolLVS   = "lvs"
	toolVGS   = "vgs"
	toolBlkid = "blkid"
)

// The values of LVMReportError.Field.
const (
	fieldSize        = "lv_size"
	fieldDataPercent = "data_percent"
	fieldOriginSize  = "origin_size"
	fieldExtentSize  = "vg_extent_size"
	fieldType        = "TYPE"
)

// LVMReportError reports output of lvs, vgs or blkid that cannot be used, from
// a command that itself succeeded.
type LVMReportError struct {
	// Tool is the command whose report it is.
	Tool string

	// Field is the reported field at fault. Empty when the report as a whole
	// could not be parsed.
	Field string

	// Values are the values reported for Field, as they were reported: none
	// when a required field is missing, several when only one is allowed.
	Values []string

	// Ref is what the report describes: a "vg/lv" reference, a volume group or
	// a device path.
	Ref string

	// Err is why the report or the value was refused. Nil when the fault is the
	// number of values.
	Err error
}

func (e *LVMReportError) Error() string {
	values := strings.Join(e.Values, ", ")
	switch {
	case e.Err != nil && e.Field == "":
		return errPrefix + "parsing " + e.Tool + " report: " + e.Err.Error()
	case e.Err != nil:
		return errPrefix + e.Tool + " reported " + e.Field + " " + strconv.Quote(values) +
			" for " + e.Ref + ": " + e.Err.Error()
	case len(e.Values) == 0:
		return errPrefix + e.missing()
	default:
		return errPrefix + e.Tool + " reported " + strconv.Itoa(len(e.Values)) + " " + e.Field +
			" values for " + e.Ref + ": " + values
	}
}

// reportedLV is the refusal of one value lvs reported for a volume.
func reportedLV(field, value, ref string, err error) error {
	return &LVMReportError{Tool: toolLVS, Field: field, Values: []string{value}, Ref: ref, Err: err}
}

// missing words a required field that was not reported.
func (e *LVMReportError) missing() string {
	switch e.Field {
	case fieldType:
		return e.Tool + " identified " + e.Ref + " but reported no " + e.Field
	case fieldExtentSize:
		return e.Tool + " reported no extent size for " + strconv.Quote(e.Ref)
	case fieldDataPercent:
		return e.Tool + " reported no " + e.Field + " for active snapshot " + e.Ref
	default:
		return e.Tool + " reported no " + e.Field + " for snapshot " + e.Ref
	}
}

func (e *LVMReportError) Unwrap() error { return e.Err }

// TagError reports tags on a volume that record nothing usable: one that cannot
// be read, or several where only one is allowed.
type TagError struct {
	// Tags are the tags at fault, whole, as LVM reported them.
	Tags []string

	// Reason completes the sentence about the tags. Empty when Err says it all.
	Reason string

	// Err is the sentinel for the kind of record, nil for a header tag.
	Err error
}

func (e *TagError) Error() string {
	var msg string
	switch {
	case len(e.Tags) != 1:
		msg = "the volume carries " + strconv.Itoa(len(e.Tags)) + " " + e.Reason + ": " + strings.Join(e.Tags, ", ")
	case e.Reason == "":
		msg = strconv.Quote(e.Tags[0])
	default:
		msg = "tag " + strconv.Quote(e.Tags[0]) + " " + e.Reason
	}
	if e.Err != nil {
		return e.Err.Error() + ": " + msg
	}
	return msg
}

func (e *TagError) Unwrap() error { return e.Err }

// TagValueError reports an identifier that cannot be stored in an LVM tag, so no
// ownership record can be written with it.
type TagValueError struct {
	// Source is where the identifier came from: "node ID", or the path of the
	// file that holds it.
	Source string

	// Value is the identifier.
	Value string

	// Err is the sentinel for an identifier the caller supplied, nil for one
	// read from the system.
	Err error
}

func (e *TagValueError) Error() string {
	if e.Err != nil {
		return e.Err.Error() + ": " + e.Source + " " + strconv.Quote(e.Value) +
			" cannot be recorded on a volume, so a mapping made here could not be attributed to it"
	}
	return errPrefix + e.Source + " holds " + strconv.Quote(e.Value) + ", which cannot be recorded"
}

func (e *TagValueError) Unwrap() error { return e.Err }
