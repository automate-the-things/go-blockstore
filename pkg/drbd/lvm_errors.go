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

import "strconv"

// The values of LVMError.Op.
const (
	opListLVs      = "listing logical volumes in"
	opActivateLV   = "activating"
	opDeactivateLV = "deactivating"
	opCreateLV     = "creating logical volume"
	opSnapshotLV   = "snapshotting logical volume"
	opRemoveLV     = "removing logical volume"
	opExtendLV     = "extending logical volume"
)

// LVMError reports a step on a logical volume or volume group that failed.
type LVMError struct {
	// Op is the step that failed, in the words of what it was doing.
	Op string

	// Ref is what the step worked on: a "vg/lv" reference, or the volume group
	// when the step was on the whole group.
	Ref string

	// Snapshot is the logical volume name of the snapshot being taken of Ref.
	// Empty for every other step.
	Snapshot string

	// Err is the underlying failure.
	Err error
}

func (e *LVMError) Error() string {
	return e.step() + ": " + e.Err.Error()
}

// step words the failed step, without its cause.
func (e *LVMError) step() string {
	switch e.Op {
	case opActivateLV, opDeactivateLV:
		return e.Op + " " + e.Ref
	case opSnapshotLV:
		return e.Op + " " + strconv.Quote(e.Ref) + " as " + strconv.Quote(e.Snapshot)
	}
	return e.Op + " " + strconv.Quote(e.Ref)
}

func (e *LVMError) Unwrap() error { return e.Err }

// fieldDataPercent is the LVMReportError.Field of a snapshot's fill level.
const fieldDataPercent = "data_percent"

// LVMReportError reports output of lvs that cannot be used, from a command that
// itself succeeded.
type LVMReportError struct {
	// Field is the reported field at fault. Empty when the report as a whole
	// could not be parsed.
	Field string

	// Value is the value reported for Field, as it was reported. Empty when the
	// field is missing.
	Value string

	// Ref is what the report describes: a "vg/lv" reference, or the volume
	// group when the report as a whole could not be parsed.
	Ref string

	// Err is why the report or the value was refused. Nil when the field is
	// missing.
	Err error
}

func (e *LVMReportError) Error() string {
	switch {
	case e.Err == nil:
		return "lvs reported no " + e.Field + " for active snapshot " + e.Ref
	case e.Field == "":
		return "parsing lvs report for " + strconv.Quote(e.Ref) + ": " + e.Err.Error()
	}
	return "lvs reported " + e.Field + " " + strconv.Quote(e.Value) + " for " + e.Ref + ": " + e.Err.Error()
}

func (e *LVMReportError) Unwrap() error { return e.Err }

// percentError reports a percentage that strconv could not read as a number.
type percentError struct {
	// Err is what strconv said of it. The message leaves it out: the
	// LVMReportError around it quotes the value already.
	Err error
}

func (e *percentError) Error() string { return "not a number" }

func (e *percentError) Unwrap() error { return e.Err }
