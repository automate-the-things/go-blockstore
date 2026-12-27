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

// ArgumentError reports an argument or a setting that a provider rejected.
//
// errors.Is(err, ErrInvalidArgument) holds for every ArgumentError. When Err
// is set, errors.Is and errors.As find it as well.
//
// The fields and the text are read by people and written to logs. The value of
// a setting that can hold a secret must not be put in any of them.
type ArgumentError struct {
	// Name is the argument or setting that was rejected, such as "volume name"
	// or "peer_node". When two settings conflict it is the one Reason names
	// first.
	Name string

	// Reason says what is wrong, as a phrase that reads on its own: it names
	// the argument, and the value where the value is safe to print.
	Reason string

	// Err is the underlying failure, or nil when the value itself is the
	// whole problem.
	Err error
}

func (e *ArgumentError) Error() string {
	msg := ErrInvalidArgument.Error() + ": " + e.Reason
	if e.Err != nil {
		msg += ": " + e.Err.Error()
	}
	return msg
}

// Unwrap returns ErrInvalidArgument, and the cause when there is one.
func (e *ArgumentError) Unwrap() []error {
	if e.Err == nil {
		return []error{ErrInvalidArgument}
	}
	return []error{ErrInvalidArgument, e.Err}
}
