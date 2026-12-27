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

package preflight

import "sort"

// Mode selects which privilege checks a provider runs before it is handed to
// its caller. Which capabilities a mode covers is each provider's own
// derivation; the modes and their settings spellings are the same for all.
type Mode int

const (
	// ModeConfigured checks the capabilities the provider's configuration will
	// exercise. It is the zero value, so a provider is checked without anybody
	// having to opt in.
	//
	// A seam the caller replaced is not checked: a provider given its own
	// mounter does not call mount(2), so mount(2) being unavailable would not
	// affect it.
	ModeConfigured Mode = iota

	// ModeAll checks every capability the provider could need, whatever seams
	// were replaced. It proves the deployment rather than this one provider.
	ModeAll

	// ModeOff runs no checks, for a caller that performs no privileged
	// operation with the provider. It is an explicit choice, never a default
	// and never inferred, because it brings back the silent failure the checks
	// exist to remove.
	ModeOff
)

// modeNames maps each settings spelling onto its mode.
var modeNames = map[string]Mode{
	"configured": ModeConfigured,
	"all":        ModeAll,
	"off":        ModeOff,
}

// ParseMode reads a mode from its settings spelling, reporting whether the
// spelling is known. The mode returned for an unknown spelling is the zero
// value, so a caller must check the second result to refuse a misspelling.
func ParseMode(raw string) (Mode, bool) {
	mode, known := modeNames[raw]
	return mode, known
}

// ModeSpellings returns the accepted settings values in a stable order, for the
// error a misspelling produces.
func ModeSpellings() []string {
	spellings := make([]string, 0, len(modeNames))
	for spelling := range modeNames {
		spellings = append(spellings, spelling)
	}
	sort.Strings(spellings)
	return spellings
}
