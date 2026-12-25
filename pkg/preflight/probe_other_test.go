// Copyright (c) 2025 Jeremy Hahn
// Copyright (c) 2025 Automate The Things, LLC
//
// This file is part of go-blockstore.
//
// Licensed under the Apache License, Version 2.0; you may not use this file
// except in compliance with the License. See the LICENSE file or visit
// https://www.apache.org/licenses/LICENSE-2.0
//
// Distributed on an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
// KIND, either express or implied.
// SPDX-License-Identifier: Apache-2.0

//go:build !linux

package preflight

import (
	"context"
	"errors"
	"strings"
	"testing"
)

// TestEveryProbeRefusesOnThisPlatform: no probe reports a capability as available off Linux.
func TestEveryProbeRefusesOnThisPlatform(t *testing.T) {
	for capability, probe := range platformProbes() {
		t.Run(string(capability), func(t *testing.T) {
			err := probe(context.Background())
			if err == nil {
				t.Fatalf("the %s probe passed on a platform with no such facility", capability)
			}
			if !errors.Is(err, ErrPlatformUnsupported) {
				t.Errorf("probe = %v, want ErrPlatformUnsupported", err)
			}
			if !errors.Is(err, ErrUnavailable) {
				t.Error("the refusal does not match the root sentinel")
			}

			var typed *CapabilityError
			if !errors.As(err, &typed) {
				t.Fatalf("probe returned %T, want a *CapabilityError", err)
			}
			if typed.Capability != capability {
				t.Errorf("Capability = %q, want %q", typed.Capability, capability)
			}
			if !strings.Contains(typed.Probe, string(capability)) {
				t.Errorf("Probe does not name the capability: %q", typed.Probe)
			}
			if typed.Remedy() == "" {
				t.Error("the refusal carries no remedy")
			}
		})
	}
}

// TestCheckRefusesEverythingOnThisPlatform ties the package entry point to the
// same answer, so a caller that never touches a probe directly still cannot get
// a false pass here.
func TestCheckRefusesEverythingOnThisPlatform(t *testing.T) {
	err := Check(context.Background(),
		CapabilityDeviceMapper, CapabilityMount, CapabilityKernelKeyring)
	if err == nil {
		t.Fatal("Check passed on a platform with none of these facilities")
	}
	if !errors.Is(err, ErrPlatformUnsupported) {
		t.Errorf("Check = %v, want ErrPlatformUnsupported", err)
	}
}
