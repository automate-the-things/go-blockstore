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

package luktest

import "strconv"

// The reasons a HeaderSizeError gives.
const (
	// ReasonNotHeaderSize means the declared size is outside the range a LUKS2
	// header can have.
	ReasonNotHeaderSize = "not a LUKS2 header size"

	// ReasonTooSmall means the container ends before the binary header does, so
	// no declared size was read.
	ReasonTooSmall = "too small to hold a header"

	// ReasonPastEnd means the declared size runs past the end of the container.
	ReasonPastEnd = "past the end of the container"
)

// HeaderSizeError reports a header whose size cannot be right.
type HeaderSizeError struct {
	// Declared is the size the header declares, in bytes. Zero when Reason is
	// ReasonTooSmall.
	Declared uint64

	// Container is the size of the container, in bytes. Zero when Reason is
	// ReasonNotHeaderSize, which does not depend on it.
	Container int

	// Reason is one of the reasons above.
	Reason string
}

func (e *HeaderSizeError) Error() string {
	declared := "the header declares " + strconv.FormatUint(e.Declared, 10) + " bytes, "
	container := strconv.Itoa(e.Container)
	switch e.Reason {
	case ReasonTooSmall:
		return "the container is " + container + " bytes, " + e.Reason
	case ReasonPastEnd:
		return declared + "past the end of a " + container + "-byte container"
	default:
		return declared + e.Reason
	}
}
