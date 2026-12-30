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

	"github.com/jeremyhahn/go-blockstore/pkg/preflight"
)

// PreflightMode selects which privilege checks New runs before it hands back a
// Provider. See preflight.Mode; requiredCapabilities derives what each mode
// checks here.
//
// It is a type of its own, not an alias, so a caller can tell the modes of two
// providers apart by type.
type PreflightMode preflight.Mode

const (
	// PreflightConfigured checks the capabilities this provider's configuration
	// will exercise, for each seam left at its real implementation. It is the
	// zero value; see preflight.ModeConfigured for why.
	PreflightConfigured = PreflightMode(preflight.ModeConfigured)

	// PreflightAll checks every capability the provider could need, whatever
	// seams were injected.
	PreflightAll = PreflightMode(preflight.ModeAll)

	// PreflightOff runs no checks. It is an explicit choice, never a default;
	// see preflight.ModeOff.
	PreflightOff = PreflightMode(preflight.ModeOff)
)

// requiredCapabilities derives the needed capabilities from the Options before defaults are applied.
func requiredCapabilities(opts Options, mode PreflightMode) []preflight.Capability {
	if mode == PreflightOff {
		return nil
	}

	all := mode == PreflightAll
	var capabilities []preflight.Capability

	// The real CommandRunner drives the LVM tools, and every LVM operation is a
	// device-mapper operation underneath.
	usesDeviceMapper := all || opts.Runner == nil

	// The real Mounter calls mount(2).
	if all || opts.Mounter == nil {
		capabilities = append(capabilities, preflight.CapabilityMount)
	}

	// Encryption needs the kernel keyring and implies device-mapper.
	if all || (opts.luks == nil && (opts.Encrypted || opts.KeyProvider != nil || opts.LUKSKeyFile != "")) {
		capabilities = append(capabilities, preflight.CapabilityKernelKeyring)
		usesDeviceMapper = true
	}

	if usesDeviceMapper {
		capabilities = append(capabilities, preflight.CapabilityDeviceMapper)
	}
	return capabilities
}

// runPreflight runs last in New, after argument validation; an empty capability set checks nothing.
func runPreflight(opts Options, mode PreflightMode) error {
	capabilities := requiredCapabilities(opts, mode)
	if len(capabilities) == 0 {
		return nil
	}
	return preflight.Check(context.Background(), capabilities...)
}
