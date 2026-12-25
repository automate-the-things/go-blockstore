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

//go:build drbd

package factory

import (
	"github.com/jeremyhahn/go-blockstore/pkg/common"
	"github.com/jeremyhahn/go-blockstore/pkg/drbd"
)

// ProviderNameDRBD is the registered name of the DRBD 9 provider.
const ProviderNameDRBD = "drbd"

// Registered here under the drbd tag, so factory imports providers and not the reverse.
func init() {
	RegisterProvider(ProviderNameDRBD, func(settings map[string]string) (common.VolumeProvider, error) {
		provider, err := drbd.New(settings)
		if err != nil {
			// Return an explicit nil so a failed construction is not a non-nil interface.
			return nil, err
		}
		return provider, nil
	})
}
