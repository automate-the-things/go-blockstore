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

package luks

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/jeremyhahn/go-enclave"
)

// TestLockedMemoryErrorAdvisesOnce covers a refusal that passes through
// LockedMemoryError in the key provider and again in the Manager.
func TestLockedMemoryErrorAdvisesOnce(t *testing.T) {
	const advice = "raise RLIMIT_MEMLOCK"
	refusal := &enclave.LockedMemoryError{Cause: errors.New("cannot allocate memory")}
	wrapped := LockedMemoryError("test", refusal)

	if again := LockedMemoryError("test", wrapped); again.Error() != wrapped.Error() {
		t.Errorf("LockedMemoryError of a wrapped error = %v, want it unchanged", again)
	}
	outer := fmt.Errorf("custom provider: %w", wrapped)
	if again := LockedMemoryError("test", outer); again.Error() != outer.Error() {
		t.Errorf("LockedMemoryError of an error that holds a wrapped one = %v, want it unchanged", again)
	}

	for name, providerErr := range map[string]error{
		"a provider that already gave the advice": wrapped,
		"a provider that returns the bare error":  refusal,
	} {
		t.Run(name, func(t *testing.T) {
			keys := func(context.Context, string) (enclave.ByteAccess, error) { return nil, providerErr }
			_, err := NewManager(nil, keys, "ns-", "test").key(context.Background(), "vol1")
			if !errors.Is(err, enclave.ErrLockedMemoryUnavailable) {
				t.Fatalf("key = %v, want ErrLockedMemoryUnavailable", err)
			}
			if n := strings.Count(err.Error(), advice); n != 1 {
				t.Errorf("key error gives the advice %d times, want once: %v", n, err)
			}
		})
	}
}
