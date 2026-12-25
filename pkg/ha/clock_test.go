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

package ha

import (
	"sync"
	"testing"
	"time"
)

// waitTimeout bounds every barrier in this package's tests. A barrier that is
// not reached is a hung controller, and a hung controller must fail the test
// with a message rather than the suite's timeout.
const waitTimeout = 5 * time.Second

// pollInterval is how often a barrier re-checks. Short enough that a test
// finishes promptly, long enough not to spin a core.
const pollInterval = 200 * time.Microsecond

// testClock is a manually driven [Clock]; nothing fires unless a test advances it.
type testClock struct {
	mu      sync.Mutex
	now     time.Time
	waiters []*clockWaiter

	// created counts every waiter ever registered. Barriers are written
	// against it rather than against the pending count, because pending is not
	// monotone: a loop that exits through a different branch of its select
	// leaves its timer behind, so "one waiter is pending" can mean an orphan
	// rather than the loop being parked where the test expects.
	created int
}

type clockWaiter struct {
	deadline time.Time
	ch       chan time.Time
}

// newTestClock returns a clock at a fixed, arbitrary instant.
func newTestClock() *testClock {
	return &testClock{now: time.Date(2026, 8, 27, 12, 0, 0, 0, time.UTC)}
}

func (c *testClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

// After registers a waiter. The channel is buffered so firing it never blocks
// the advancing goroutine, matching time.After.
func (c *testClock) After(d time.Duration) <-chan time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	w := &clockWaiter{deadline: c.now.Add(d), ch: make(chan time.Time, 1)}
	c.waiters = append(c.waiters, w)
	c.created++
	return w.ch
}

// Advance moves the clock and fires every waiter now due.
func (c *testClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.now = c.now.Add(d)
	now := c.now
	var due, keep []*clockWaiter
	for _, w := range c.waiters {
		if !w.deadline.After(now) {
			due = append(due, w)
		} else {
			keep = append(keep, w)
		}
	}
	c.waiters = keep
	c.mu.Unlock()

	for _, w := range due {
		w.ch <- now
	}
}

// registered returns the monotone count of waiters ever created.
func (c *testClock) registered() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.created
}

// awaitTimers blocks until at least n timers have been registered, so an advance is never lost.
func (c *testClock) awaitTimers(t *testing.T, n int) {
	t.Helper()
	deadline := time.Now().Add(waitTimeout)
	for c.registered() < n {
		if time.Now().After(deadline) {
			t.Fatalf("the controller registered only %d timer(s); the test waited for %d", c.registered(), n)
		}
		time.Sleep(pollInterval)
	}
}

// waitFor polls cond until it holds, failing the test with the given message if
// it does not within waitTimeout.
func waitFor(t *testing.T, cond func() bool, format string, args ...any) {
	t.Helper()
	deadline := time.Now().Add(waitTimeout)
	for {
		if cond() {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf(format, args...)
		}
		time.Sleep(pollInterval)
	}
}
