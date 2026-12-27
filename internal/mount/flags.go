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

package mount

// The MS_* bits, exported for callers that assert on what a mount was given.
// They are the values the option table in options.go uses, and are all zero off
// Linux.
const (
	ReadOnly = msRDONLY
	NoSUID   = msNOSUID
	NoDev    = msNODEV
	NoATime  = msNOATIME
)
