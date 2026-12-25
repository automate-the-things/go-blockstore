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

// Package common defines the core types, interfaces, and errors shared across
// go-blockstore.
//
// It declares the VolumeProvider and ReplicatedProvider interfaces that
// block-storage backends implement, the Coordinator and Lease interfaces the
// library depends on for distributed coordination (defined here so the library
// never imports a concrete consensus store — callers inject an implementation),
// the LivenessOracle a deployment supplies to say whether an attachment still
// has a live owner (declared here for the same reason: whether an attachment
// has an owner at all is a property of the DEPLOYMENT, not of a block
// provider), the value types describing volumes, snapshots, replication and
// mount options, and the canonical error sentinels.
package common
