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

// The values of SecretError.Op. Error writes them in front of the cause, and
// words a failure that has no cause from the other fields.
const (
	opSecretRead   = "reading the replication secret file"
	opSecretSize   = "sizing the replication secret file"
	opSecretLock   = "locking memory for the replication secret"
	opSecretObtain = "obtaining the replication secret"
	opSecretWrite  = "writing the replication secret"
)

// SecretError reports a failed step in taking the replication secret from its
// source or writing it to a resource file. No field holds any part of the
// secret.
type SecretError struct {
	// Op is the step that failed, in the words of what it was doing.
	Op string

	// Resource is the DRBD resource the secret is for. Empty when the step was
	// on the secret file, which is not specific to a resource.
	Resource string

	// Size is the size of the secret file in bytes, when it was determined.
	Size int64

	// Limit is the largest secret file that is read, in bytes. Zero when the
	// failure is not about the size.
	Limit int64

	// Err is the underlying failure. Nil when the file's size is refused, and
	// when the secret provider returned no secret and no error.
	Err error
}

func (e *SecretError) Error() string {
	if e.Err == nil {
		return e.refusal()
	}
	msg := e.Op
	if e.Resource != "" {
		msg += " for " + strconv.Quote(e.Resource)
	}
	return msg + ": " + e.Err.Error()
}

// refusal words a failure that has no underlying cause.
func (e *SecretError) refusal() string {
	switch {
	case e.Op == opSecretObtain:
		return "the secret provider returned no secret for " + strconv.Quote(e.Resource)
	case e.Size > e.Limit:
		return "the replication secret file is " + strconv.FormatInt(e.Size, 10) + " bytes, over the " +
			strconv.FormatInt(e.Limit, 10) + "-byte limit"
	default:
		return "the replication secret file is empty"
	}
}

func (e *SecretError) Unwrap() error { return e.Err }
