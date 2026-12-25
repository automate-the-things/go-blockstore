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

package mount

import (
	"context"
	"sync"
)

// Fake is a Mounter that records what it was asked to do instead of doing it.
//
// It lives beside the seam rather than in each provider's test files for the
// same reason the seam itself does: two fakes for one interface drift, and a
// provider whose fake accepts a call the real Mounter would refuse is a
// provider whose tests pass for the wrong reason. pkg/local and pkg/drbd drive
// this one.
//
// It is in a non-test file because it is consumed across package boundaries,
// which a _test.go file cannot be. It is exported from an INTERNAL package, so
// it is still unreachable from outside this module.
//
// The zero value is ready to use, and it is safe for concurrent use — the
// providers' tests race their operations against each other deliberately.
type Fake struct {
	mu         sync.Mutex
	mounts     []Call
	unmounts   []string
	mountErr   error
	unmountErr error
	mountHook  func()
}

// Call is one recorded Mount, in the terms mount(2) takes rather than the
// terms a caller wrote: the flags are already split from the data, so a test
// asserts on what the kernel would actually have been given.
type Call struct {
	Source string
	Target string
	FSType string
	Flags  uintptr
	Data   string
}

// Mount records a mount instead of performing one.
func (f *Fake) Mount(_ context.Context, source, target, fsType string, flags uintptr, data string) error {
	f.mu.Lock()
	f.mounts = append(f.mounts, Call{Source: source, Target: target, FSType: fsType, Flags: flags, Data: data})
	hook, err := f.mountHook, f.mountErr
	f.mu.Unlock()

	if hook != nil {
		hook()
	}
	return err
}

// OnMount registers a function to run as a mount is made.
//
// It is how a test reaches the window after mount(2) has succeeded and before
// whatever the caller does next — the window a compensating action has to
// survive, since the most likely thing to happen in it is the caller giving up.
func (f *Fake) OnMount(hook func()) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.mountHook = hook
}

// Unmount records an unmount instead of performing one.
func (f *Fake) Unmount(_ context.Context, target string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.unmounts = append(f.unmounts, target)
	return f.unmountErr
}

// MountCalls returns the mounts recorded so far.
func (f *Fake) MountCalls() []Call {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]Call(nil), f.mounts...)
}

// UnmountCalls returns the unmount targets recorded so far.
func (f *Fake) UnmountCalls() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.unmounts...)
}

// FailMount makes every subsequent Mount return err.
func (f *Fake) FailMount(err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.mountErr = err
}

// FailUnmount makes every subsequent Unmount return err.
func (f *Fake) FailUnmount(err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.unmountErr = err
}

// Reset forgets what has been recorded, leaving any scripted failures in place.
func (f *Fake) Reset() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.mounts, f.unmounts = nil, nil
}

// Compile-time proof that the fake and the real implementation stay
// interchangeable.
var _ Mounter = (*Fake)(nil)
