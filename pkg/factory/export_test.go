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

package factory

// UnregisterProviderForTest removes a provider registration; tests pair every registration with it in t.Cleanup.
func UnregisterProviderForTest(name string) {
	mu.Lock()
	defer mu.Unlock()
	delete(providerRegistry, name)
}
