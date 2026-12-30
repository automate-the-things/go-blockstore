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

package ha

import (
	"strconv"
	"strings"
)

// Operations whose message does not follow the general form of
// [VolumeError.Error].
const (
	// opVoidPromotion puts the cause in parentheses: the promotion is void
	// whether or not the provider reported a failure of its own.
	opVoidPromotion = "the promotion of"

	// opShutdownDemote leaves the volume out: Prior has already named it.
	opShutdownDemote = "the demote did not complete either"
)

// VolumeError reports a failure of one volume: its lease, its promotion or its
// demotion.
type VolumeError struct {
	// Op is the operation that failed, in the words of what it was doing.
	// Empty when Sentinel says it all.
	Op string

	// VolumeID is the volume.
	VolumeID string

	// Detail is the text that follows the volume in the message, with its own
	// leading space or punctuation. Empty when there is nothing to add.
	Detail string

	// Prior is the failure this one came on top of, such as the fence that
	// made a demotion necessary. Nil when there was none.
	Prior error

	// Sentinel is the package's Err* value for this kind of failure. Nil when
	// it has none.
	Sentinel error

	// Err is the underlying failure. Nil when the controller itself refused.
	Err error
}

func (e *VolumeError) Error() string {
	var b strings.Builder
	if e.Prior != nil {
		b.WriteString(e.Prior.Error() + "; ")
	}
	if e.Sentinel != nil {
		b.WriteString(e.Sentinel.Error() + ": ")
	}
	b.WriteString(e.Op)
	if e.Op != opShutdownDemote {
		if e.Op != "" {
			b.WriteString(" ")
		}
		b.WriteString(strconv.Quote(e.VolumeID))
	}
	b.WriteString(e.Detail)
	switch {
	case e.Err == nil:
	case e.Op == opVoidPromotion:
		b.WriteString(" (the promotion itself reported: " + e.Err.Error() + ")")
	default:
		b.WriteString(": " + e.Err.Error())
	}
	return b.String()
}

// Unwrap returns Prior, Sentinel and Err, in that order, without the nil ones.
func (e *VolumeError) Unwrap() []error {
	var errs []error
	for _, err := range []error{e.Prior, e.Sentinel, e.Err} {
		if err != nil {
			errs = append(errs, err)
		}
	}
	return errs
}

// RetryError reports an operation that was tried again until its attempts or
// its time ran out.
type RetryError struct {
	// Attempts is how many times the operation was tried.
	Attempts int

	// Err is the failure of the last attempt.
	Err error
}

func (e *RetryError) Error() string {
	return "after " + strconv.Itoa(e.Attempts) + " attempts: " + e.Err.Error()
}

func (e *RetryError) Unwrap() error { return e.Err }
