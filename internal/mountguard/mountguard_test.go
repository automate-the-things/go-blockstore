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

package mountguard

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/jeremyhahn/go-blockstore/internal/mountinfo"
	"github.com/jeremyhahn/go-blockstore/pkg/preflight"
)

// plainTable is a mount table with none of the optional propagation half — the
// shape a caller outside this module can legitimately build, since
// PropagationOf is deliberately not on Table.
type plainTable struct{}

func (plainTable) MountPointsFor(context.Context, string) ([]string, error)        { return nil, nil }
func (plainTable) VisibleMountPointsFor(context.Context, string) ([]string, error) { return nil, nil }

// readerTable answers the propagation question from a script, and records the
// context it was asked on — which is the only way to see that the rollback did
// not inherit a dead one.
type readerTable struct {
	plainTable

	id         uint32
	propagates bool
	spelling   string
	err        error

	calls   int
	lastErr error
}

func (r *readerTable) PropagationOf(ctx context.Context, _, _ string) (uint32, bool, string, error) {
	r.calls++
	r.lastErr = ctx.Err()
	return r.id, r.propagates, r.spelling, r.err
}

func TestPolicyVocabulary(t *testing.T) {
	for spelling, want := range map[string]Policy{"unchecked": Unchecked, "shared": Shared} {
		got, known := Parse(spelling)
		if !known || got != want {
			t.Errorf("Parse(%q) = %v, %v; want %v, true", spelling, got, known, want)
		}
		if got.String() != spelling {
			t.Errorf("%v.String() = %q, want %q: the parser and the rendering must not drift", got, got.String(), spelling)
		}
		if !got.Valid() {
			t.Errorf("%v.Valid() = false", got)
		}
	}

	if _, known := Parse("share"); known {
		t.Error(`Parse("share") reported a misspelling as known, which would turn a typo into "off"`)
	}

	// The fail-open an exported integer type makes reachable: every comparison
	// in this package is against Shared, so an unknown value behaves exactly
	// like "off" unless somebody refuses it.
	unknown := Policy(2)
	if unknown.Valid() {
		t.Error("Policy(2).Valid() = true, so a wrong number would silently disable the guard")
	}
	if unknown.String() != "unknown(2)" {
		t.Errorf("Policy(2).String() = %q, want it to show the number a caller wrote", unknown.String())
	}

	if got := Spellings(); len(got) != 2 || got[0] != "shared" || got[1] != "unchecked" {
		t.Errorf("Spellings() = %v, want the accepted values in a stable order", got)
	}
}

func TestCanReport(t *testing.T) {
	if (Guard{}).CanReport() {
		t.Error("a guard with no table reports that it can answer")
	}
	if (Guard{Table: plainTable{}}).CanReport() {
		t.Error("a table without PropagationOf reports that it can answer")
	}
	if !(Guard{Table: &readerTable{}}).CanReport() {
		t.Error("a table with PropagationOf reports that it cannot answer")
	}
}

// TestVerifyDoesNothingWhenTheGuardIsOff is the off-by-default behavior: no
// lookup happens at all, so a provider that never turned the guard on does not
// pay for it or fail because of it.
func TestVerifyDoesNothingWhenTheGuardIsOff(t *testing.T) {
	table := &readerTable{err: errors.New("the table must not be read")}

	id, err := (Guard{Policy: Unchecked, Table: table}).Verify(context.Background(), "/dev/x", "/mnt/x")
	if id != 0 || err != nil {
		t.Fatalf("Verify with the guard off = %d, %v; want 0, nil", id, err)
	}
	if table.calls != 0 {
		t.Errorf("the mount table was read %d times with the guard off", table.calls)
	}
}

// TestVerifyRefusesRatherThanPassesWhenItCannotSee is the property the whole
// package exists for: a guard that cannot check must not report what a passing
// guard reports.
func TestVerifyRefusesRatherThanPassesWhenItCannotSee(t *testing.T) {
	unreadable := errors.New("opening /proc/self/mountinfo: permission denied")

	for name, tc := range map[string]struct {
		guard   Guard
		wantErr error
	}{
		"the table cannot answer the question at all": {
			guard:   Guard{Policy: Shared, Table: plainTable{}},
			wantErr: ErrTableCannotReport,
		},
		// A provider that never set a table. pkg/drbd refuses one at
		// construction and pkg/local skips the check for it, so this is the
		// branch neither provider can reach — and the one where a guard that
		// treated "no table" as "nothing to worry about" would fail open.
		"there is no table": {
			guard:   Guard{Policy: Shared},
			wantErr: ErrTableCannotReport,
		},
		"the table could not be read": {
			guard:   Guard{Policy: Shared, Table: &readerTable{err: unreadable}},
			wantErr: unreadable,
		},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := tc.guard.Verify(context.Background(), "/dev/x", "/mnt/x")

			var capErr *preflight.CapabilityError
			if !errors.As(err, &capErr) {
				t.Fatalf("Verify = %v, want a preflight.CapabilityError", err)
			}
			if capErr.Capability != preflight.CapabilityMountPropagation {
				t.Errorf("Capability = %q, want %q", capErr.Capability, preflight.CapabilityMountPropagation)
			}
			if capErr.Cause != preflight.CauseIndeterminate {
				t.Errorf("Cause = %q, want %q", capErr.Cause, preflight.CauseIndeterminate)
			}
			if !errors.Is(err, tc.wantErr) {
				t.Errorf("Verify = %v, want it to wrap %v", err, tc.wantErr)
			}
		})
	}
}

func TestVerifyRefusesAMountThatDoesNotPropagate(t *testing.T) {
	table := &readerTable{id: 7, propagates: false, spelling: "private"}

	id, err := (Guard{Policy: Shared, Table: table}).Verify(context.Background(), "/dev/x", "/mnt/x")
	if id != 7 {
		t.Errorf("id = %d, want 7: the rollback needs the identity even on a refusal", id)
	}
	var capErr *preflight.CapabilityError
	if !errors.As(err, &capErr) || capErr.Cause != preflight.CauseMountNotPropagated {
		t.Fatalf("Verify of a private mount = %v, want CauseMountNotPropagated", err)
	}
	if !strings.Contains(capErr.Probe, "private") {
		t.Errorf("Probe = %q, want it to name what the kernel reported", capErr.Probe)
	}
}

func TestVerifyAcceptsAMountThatPropagates(t *testing.T) {
	table := &readerTable{id: 9, propagates: true, spelling: "shared:214"}

	id, err := (Guard{Policy: Shared, Table: table}).Verify(context.Background(), "/dev/x", "/mnt/x")
	if id != 9 || err != nil {
		t.Fatalf("Verify of a shared mount = %d, %v; want 9, nil", id, err)
	}
}

// TestVerifyReadsTheTableEvenOnADeadContext requires the mount table read to happen before reporting cancellation.
func TestVerifyReadsTheTableEvenOnADeadContext(t *testing.T) {
	table := &readerTable{id: 11, propagates: true, spelling: "shared:1"}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	id, err := (Guard{Policy: Shared, Table: table}).Verify(ctx, "/dev/x", "/mnt/x")
	if table.calls != 1 {
		t.Fatalf("the table was read %d times on a canceled context, want 1", table.calls)
	}
	if table.lastErr != nil {
		t.Errorf("the lookup ran on a context reporting %v, want one detached from the caller's", table.lastErr)
	}
	if id != 11 {
		t.Errorf("id = %d, want 11: the mount the caller no longer wants must still be identifiable", id)
	}
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("Verify = %v, want it to report the cancellation", err)
	}
}

// TestUnwindRemovesTheMountItRefused is the plain path: the target is still this
// call's mount, so it goes.
func TestUnwindRemovesTheMountItRefused(t *testing.T) {
	table := &readerTable{id: 5}
	finding := errors.New("the mount is private")

	var unmounted []string
	err := (Guard{Policy: Shared, Table: table}).Unwind(context.Background(), "/dev/x", "/mnt/x", 5, finding,
		func(_ context.Context, target string) error {
			unmounted = append(unmounted, target)
			return nil
		})

	if !errors.Is(err, finding) {
		t.Errorf("Unwind = %v, want the guard's finding back", err)
	}
	if len(unmounted) != 1 || unmounted[0] != "/mnt/x" {
		t.Errorf("unmounted = %v, want exactly the refused target", unmounted)
	}
}

// TestUnwindLeavesAMountThatIsNoLongerOurs covers every way the rollback can
// decline, and each one keeps the finding: the reason the mount is there and
// what happened to the cleanup are two facts about one event, and an operator
// needs both.
func TestUnwindLeavesAMountThatIsNoLongerOurs(t *testing.T) {
	unreadable := errors.New("the table went away")
	umountFailed := errors.New("umount: target is busy")

	for name, tc := range map[string]struct {
		guard       Guard
		umount      func(context.Context, string) error
		wantErr     error
		wantUnmount bool
	}{
		"the table cannot answer": {
			guard:   Guard{Policy: Shared, Table: plainTable{}},
			wantErr: ErrTableCannotReport,
		},
		"the table could not be read": {
			guard:   Guard{Policy: Shared, Table: &readerTable{err: unreadable}},
			wantErr: unreadable,
		},
		// A second mount of the same device stacked on the same path.
		"a different mount is at the target now": {
			guard:   Guard{Policy: Shared, Table: &readerTable{id: 6}},
			wantErr: ErrTargetTakenOver,
		},
		// Without an ID nothing shows that another mount took the target.
		"the table gives no ID any more": {
			guard:   Guard{Policy: Shared, Table: &readerTable{id: UnknownID}},
			wantErr: ErrMountUnidentified,
		},
		"the unmount itself failed": {
			guard:       Guard{Policy: Shared, Table: &readerTable{id: 5}},
			umount:      func(context.Context, string) error { return umountFailed },
			wantErr:     umountFailed,
			wantUnmount: true,
		},
	} {
		t.Run(name, func(t *testing.T) {
			finding := errors.New("the mount is private")
			called := false
			umount := tc.umount
			if umount == nil {
				umount = func(context.Context, string) error { return nil }
			}
			wrapped := func(ctx context.Context, target string) error {
				called = true
				return umount(ctx, target)
			}

			err := tc.guard.Unwind(context.Background(), "/dev/x", "/mnt/x", 5, finding, wrapped)
			if !errors.Is(err, finding) {
				t.Errorf("Unwind = %v, want the guard's finding carried through", err)
			}
			if !errors.Is(err, tc.wantErr) {
				t.Errorf("Unwind = %v, want it to also report %v", err, tc.wantErr)
			}
			for _, other := range []error{ErrTargetTakenOver, ErrMountUnidentified} {
				if errors.Is(err, other) && !errors.Is(tc.wantErr, other) {
					t.Errorf("Unwind = %v, want it not to report %v", err, other)
				}
			}
			if called != tc.wantUnmount {
				t.Errorf("umount called = %v, want %v", called, tc.wantUnmount)
			}
		})
	}
}

// TestUnwindRunsOnItsOwnContext is the review finding that makes the rollback
// work at all in the case it is most likely to run: the caller's context already
// dead. Reusing it would fail the mount-table read instantly and leave behind
// exactly the mount this exists to remove.
// recoveringTable fails its first propagation read and answers the later ones,
// and lists the paths the device is mounted at.
type recoveringTable struct {
	readerTable

	firstErr error
	laterErr error
	paths    []string
	pathsErr error
}

func (r *recoveringTable) PropagationOf(ctx context.Context, device, target string) (uint32, bool, string, error) {
	r.err = r.laterErr
	if r.calls == 0 {
		r.err = r.firstErr
	}
	if r.err != nil {
		r.calls++
		return 0, false, "", r.err
	}
	return r.readerTable.PropagationOf(ctx, device, target)
}

func (r *recoveringTable) MountPointsFor(context.Context, string) ([]string, error) {
	return r.paths, r.pathsErr
}

// TestUnwindAfterVerifyCouldNotReadTheTable covers a refusal that carries no
// mount identity: whatever a later read shows, the mount stays and the error
// tells the operator to look for it.
func TestUnwindAfterVerifyCouldNotReadTheTable(t *testing.T) {
	unreadable := errors.New("reading the mount table failed once")
	covered := errors.New("another device is visible at the target")
	unlisted := errors.New("listing the mount points failed")

	for name, tc := range map[string]struct {
		table *recoveringTable
	}{
		"the only mount of the device at the target": {
			table: &recoveringTable{paths: []string{"/mnt/other", "/mnt/x"}},
		},
		"two mounts of the device at the target": {
			table: &recoveringTable{paths: []string{"/mnt/x", "/mnt/x"}},
		},
		"the mount left between the two reads": {
			table: &recoveringTable{paths: []string{"/mnt/other"}},
		},
		"another device is visible at the target": {
			table: &recoveringTable{laterErr: covered, paths: []string{"/mnt/x"}},
		},
		"the mount points could not be listed": {
			table: &recoveringTable{pathsErr: unlisted},
		},
	} {
		t.Run(name, func(t *testing.T) {
			tc.table.id, tc.table.firstErr = 7, unreadable
			guard := Guard{Policy: Shared, Table: tc.table}

			id, finding := guard.Verify(context.Background(), "/dev/x", "/mnt/x")
			if id != UnknownID || !errors.Is(finding, unreadable) {
				t.Fatalf("Verify = %d, %v; want UnknownID and the read failure", id, finding)
			}

			var unmounted []string
			err := guard.Unwind(context.Background(), "/dev/x", "/mnt/x", id, finding,
				func(_ context.Context, target string) error {
					unmounted = append(unmounted, target)
					return nil
				})

			if !errors.Is(err, unreadable) {
				t.Errorf("Unwind = %v, want the guard's finding carried through", err)
			}
			if !errors.Is(err, ErrMountUnidentified) {
				t.Errorf("Unwind = %v, want it to also report %v", err, ErrMountUnidentified)
			}
			for _, want := range []string{"may still be mounted at the target", "unmount it by hand"} {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("Unwind = %v, want it to tell the operator %q", err, want)
				}
			}
			if errors.Is(err, ErrTargetTakenOver) {
				t.Errorf("Unwind = %v, which claims a takeover nobody observed", err)
			}
			if len(unmounted) != 0 {
				t.Errorf("unmounted = %v, want the mount left in place", unmounted)
			}
		})
	}
}

// stackTable is a target with a stack of mounts of one device, lowest first,
// that changes after a given read.
type stackTable struct {
	plainTable

	stack   []uint32
	covered error

	reads  int
	change map[int]func(*stackTable)
}

func (s *stackTable) read() {
	s.reads++
	if change := s.change[s.reads-1]; change != nil {
		change(s)
	}
}

func (s *stackTable) PropagationOf(context.Context, string, string) (uint32, bool, string, error) {
	s.read()
	if s.covered != nil {
		return 0, false, "", s.covered
	}
	return s.stack[len(s.stack)-1], false, "private", nil
}

func (s *stackTable) MountPointsFor(context.Context, string) ([]string, error) {
	s.read()
	paths := make([]string, len(s.stack))
	for i := range paths {
		paths[i] = "/mnt/x"
	}
	return paths, nil
}

// TestUnwindLeavesAMountThatChangedBetweenTheReads changes the mounts at the
// target before or between the reads of a rollback that has no identity: no read
// can tell whose mount is there, so nothing is unmounted.
func TestUnwindLeavesAMountThatChangedBetweenTheReads(t *testing.T) {
	covered := errors.New("another device is visible at the target")
	becomes := func(ids ...uint32) func(*stackTable) {
		return func(s *stackTable) { s.stack = ids }
	}

	for name, tc := range map[string]struct {
		stack  []uint32
		change map[int]func(*stackTable)
	}{
		"replaced before the first read of the rollback": {
			stack:  []uint32{7},
			change: map[int]func(*stackTable){0: becomes(8)},
		},
		"a second mount lands after the first read": {
			stack:  []uint32{7},
			change: map[int]func(*stackTable){1: becomes(7, 8)},
		},
		"a second mount lands after the second read": {
			stack:  []uint32{7},
			change: map[int]func(*stackTable){2: becomes(7, 8)},
		},
		"another mount replaces it after the first read": {
			stack:  []uint32{7},
			change: map[int]func(*stackTable){1: becomes(8)},
		},
		"the upper mount leaves after the first read": {
			stack:  []uint32{7, 8},
			change: map[int]func(*stackTable){1: becomes(7)},
		},
		"another device covers it after the second read": {
			stack:  []uint32{7},
			change: map[int]func(*stackTable){2: func(s *stackTable) { s.covered = covered }},
		},
		"the table gives no identity": {
			stack: []uint32{UnknownID},
		},
	} {
		t.Run(name, func(t *testing.T) {
			finding := errors.New("reading the mount table failed once")
			table := &stackTable{stack: tc.stack, change: tc.change}

			var unmounted []string
			err := (Guard{Policy: Shared, Table: table}).Unwind(context.Background(), "/dev/x", "/mnt/x", UnknownID, finding,
				func(_ context.Context, target string) error {
					unmounted = append(unmounted, target)
					return nil
				})

			if !errors.Is(err, finding) {
				t.Errorf("Unwind = %v, want the guard's finding carried through", err)
			}
			if !errors.Is(err, ErrMountUnidentified) {
				t.Errorf("Unwind = %v, want it to also report %v", err, ErrMountUnidentified)
			}
			if len(unmounted) != 0 {
				t.Errorf("unmounted = %v, want the mount left in place", unmounted)
			}
		})
	}
}

func TestUnwindRunsOnItsOwnContext(t *testing.T) {
	table := &readerTable{id: 5}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	var unmountCtxErr error
	err := (Guard{Policy: Shared, Table: table}).Unwind(ctx, "/dev/x", "/mnt/x", 5, errors.New("refused"),
		func(ctx context.Context, _ string) error {
			unmountCtxErr = ctx.Err()
			return nil
		})
	if err == nil {
		t.Fatal("Unwind = nil, want the finding back")
	}
	if table.lastErr != nil {
		t.Errorf("the mount-table read ran on a context reporting %v, want a detached one", table.lastErr)
	}
	if unmountCtxErr != nil {
		t.Errorf("the unmount ran on a context reporting %v, want a detached one", unmountCtxErr)
	}
}

// TestUnwindContextIsBounded keeps the detachment from becoming a cleanup that
// can hang forever.
func TestUnwindContextIsBounded(t *testing.T) {
	ctx, cancel := UnwindContext(context.Background())
	defer cancel()

	deadline, ok := ctx.Deadline()
	if !ok {
		t.Fatal("UnwindContext returned a context with no deadline")
	}
	if remaining := time.Until(deadline); remaining <= 0 || remaining > unwindTimeout {
		t.Errorf("deadline is %v away, want it within (0, %v]", remaining, unwindTimeout)
	}
}

// visibleTable is a plain table with the device visible at the given paths.
type visibleTable struct {
	plainTable
	visible []string
	err     error
}

func (v visibleTable) VisibleMountPointsFor(context.Context, string) ([]string, error) {
	return v.visible, v.err
}

// TestCheckMountIDTellsMountsApart: only the mount seen before passes the check after.
func TestCheckMountIDTellsMountsApart(t *testing.T) {
	unreadable := errors.New("unreadable")
	for name, tc := range map[string]struct {
		before, after mountinfo.Table
		wantID        uint32
		first, second error
	}{
		"same mount":             {before: &readerTable{id: 7}, after: &readerTable{id: 7}, wantID: 7},
		"another mount":          {before: &readerTable{id: 7}, after: &readerTable{id: 8}, wantID: 7, second: ErrMountReplaced},
		"unreadable before":      {before: &readerTable{err: unreadable}, first: unreadable},
		"unreadable after":       {before: &readerTable{id: 7}, after: &readerTable{err: unreadable}, wantID: 7, second: unreadable},
		"no ID in the answer":    {before: &readerTable{}, first: ErrNoMountID},
		"no reader, visible":     {before: visibleTable{visible: []string{"/mnt/x"}}, first: ErrNoMountID},
		"no reader, never there": {before: visibleTable{}, first: ErrNoMountID},
		"no reader, unreadable":  {before: visibleTable{err: unreadable}, first: ErrNoMountID},
		"no reader after":        {before: &readerTable{id: 7}, after: visibleTable{visible: []string{"/mnt/x"}}, wantID: 7, second: ErrNoMountID},
		"no ID after":            {before: &readerTable{id: 7}, after: &readerTable{}, wantID: 7, second: ErrNoMountID},
		"no table at all":        {first: ErrTableCannotReport},
	} {
		t.Run(name, func(t *testing.T) {
			id, err := (Guard{Table: tc.before}).MountID(context.Background(), "/dev/x", "/mnt/x")
			if id != tc.wantID || !errors.Is(err, tc.first) {
				t.Fatalf("MountID = %d, %v; want %d, %v", id, err, tc.wantID, tc.first)
			}
			if tc.first != nil {
				return
			}
			if err := (Guard{Table: tc.after}).CheckMountID(context.Background(), "/dev/x", "/mnt/x", id); !errors.Is(err, tc.second) {
				t.Errorf("CheckMountID = %v, want %v", err, tc.second)
			}
		})
	}
}

// TestCheckMountIDNeverAcceptsUnknownID: two IDs that were never read are not the same mount.
func TestCheckMountIDNeverAcceptsUnknownID(t *testing.T) {
	for name, table := range map[string]mountinfo.Table{
		"a table with IDs":     &readerTable{id: 7},
		"a table that gives 0": &readerTable{},
		"a table without IDs":  visibleTable{visible: []string{"/mnt/x"}},
	} {
		t.Run(name, func(t *testing.T) {
			err := (Guard{Table: table}).CheckMountID(context.Background(), "/dev/x", "/mnt/x", UnknownID)
			if !errors.Is(err, ErrNoMountID) {
				t.Errorf("CheckMountID = %v, want %v", err, ErrNoMountID)
			}
		})
	}
}

// TestTheRemedyTellsAMissingIDFromAnUnreadableTable: preflight cannot import this package, so only the marker on
// ErrNoMountID leads it to the remedy.
func TestTheRemedyTellsAMissingIDFromAnUnreadableTable(t *testing.T) {
	const ids, proc = "has to supply mount IDs", "/proc"
	unreadable := &mountinfo.ReadError{Path: mountinfo.ProcPath, Err: errors.New("unreadable")}
	for name, tc := range map[string]struct {
		table         mountinfo.Table
		want, wantNot string
	}{
		"no ID in the answer": {table: &readerTable{}, want: ids, wantNot: proc},
		"no reader":           {table: visibleTable{}, want: ids, wantNot: proc},
		"unreadable":          {table: &readerTable{err: unreadable}, want: proc, wantNot: ids},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := (Guard{Table: tc.table}).MountID(context.Background(), "/dev/x", "/mnt/x")
			remedy := (&preflight.CapabilityError{
				Capability: preflight.CapabilityMountPropagation,
				Cause:      preflight.CauseIndeterminate,
				Err:        err,
			}).Remedy()
			if !strings.Contains(remedy, tc.want) || strings.Contains(remedy, tc.wantNot) {
				t.Errorf("the remedy for %v = %q, want %q in it and not %q", err, remedy, tc.want, tc.wantNot)
			}
		})
	}
}
