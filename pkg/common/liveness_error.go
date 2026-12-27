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

package common

// LivenessError reports that LivenessOf got no usable answer about an
// attachment.
//
// errors.Is(err, ErrLivenessIndeterminate) holds for every LivenessError. When
// Err is set, errors.Is and errors.As find it as well.
type LivenessError struct {
	// Reason says why there is no answer, as a phrase that reads on its own. It
	// is empty when the oracle failed, and Err is then the whole reason.
	Reason string

	// State is what the oracle answered, when the reason is that the answer is
	// not one this package defines. It is never a valid Liveness. It is empty
	// for every other reason, and also when the oracle answered nothing.
	State Liveness

	// Err is the oracle's own error, or nil when the oracle did not return one.
	Err error
}

func (e *LivenessError) Error() string {
	msg := ErrLivenessIndeterminate.Error()
	if e.Reason != "" {
		msg += ": " + e.Reason
	}
	if e.Err != nil {
		msg += ": " + e.Err.Error()
	}
	return msg
}

// Unwrap returns ErrLivenessIndeterminate, and the cause when there is one.
func (e *LivenessError) Unwrap() []error {
	if e.Err == nil {
		return []error{ErrLivenessIndeterminate}
	}
	return []error{ErrLivenessIndeterminate, e.Err}
}
