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

//go:build linux

package luks

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

// devProbe is what probeDevTidying does on a host, with a device-mapper target of its own.
type devProbe struct {
	// target is the target's name and UUID, for an error that says it may still be live.
	target string
	// create makes the target the way go-luks2 makes its own, and returns its device
	// number. When it fails it has removed what it made, or its error says that it could not.
	create func() (uint64, error)
	// appeared says whether the target's node and its link in /dev/mapper lead to number.
	appeared func(number uint64) bool
	// remove removes the target by its UUID and says what became of it; it fails too,
	// naming them, when the target is gone and files of it stay in /dev.
	remove   func() (removal, error)
	patience time.Duration // how long the files may take to appear
	interval time.Duration // how often to look meanwhile
}

// removal is what became of a target that was to be removed. An error beside it does not
// tell: there is one too when the target is gone and files of it stay in /dev.
type removal int

const (
	mayBeLive  removal = iota // it was not removed, and can still be there
	wasGone                   // there was no such target, or no longer
	wasRemoved                // it was there, and the kernel removed it
)

// removeOrRetry removes a target with remove, and once more after interval when the first
// attempt leaves it possibly live. The error of a first attempt that failed is returned
// whatever the second does. target names the target in the error when both fail.
func removeOrRetry(remove func() (removal, error), target string, interval time.Duration) (removal, error) {
	became, first := remove()
	if became != mayBeLive {
		return became, first
	}
	time.Sleep(interval)
	became, second := remove()
	if became != mayBeLive {
		return became, errors.Join(fmt.Errorf("the first attempt to remove the target failed, and it is gone after the second: %w",
			first), second)
	}
	return mayBeLive, fmt.Errorf("the target may still be live: %s: %w; the second attempt failed too: %w", target, first, second)
}

// probeDevTidying says whether this host gives a target its files in /dev and takes them
// away again when the kernel removes the target, by seeing it happen to a small target of
// its own. However it ends, it has tried to remove that target, and once more if the first
// attempt failed; when both fail, its error says that the target may still be live.
//
// What goes in /dev for a target is /dev/dm-<minor>, and the link /dev/mapper/<name>. udev
// with device-mapper's rules makes the link on the target's activation, and the kernel or
// udev the node. go-luks2 makes either itself only when the link has not appeared within its
// wait, and then only go-luks2's own removal removes them again: a host that does not make
// them keeps what go-luks2 made after a removal by the kernel, and a minor used again later
// gives those paths to an unrelated device. Whether the rules in force do that is not read
// from them; the probe's target shows it.
func probeDevTidying(p devProbe) (err error) {
	number, err := p.create()
	if err != nil {
		return fmt.Errorf("making a device-mapper target of its own: %w", err)
	}
	tried := false
	defer func() {
		if !tried {
			if _, cleanup := removeOrRetry(p.remove, p.target, p.interval); cleanup != nil {
				err = errors.Join(err, fmt.Errorf("removing the probe's target: %w", cleanup))
			}
		}
	}()

	for deadline := time.Now().Add(p.patience); !p.appeared(number); time.Sleep(p.interval) {
		if time.Now().After(deadline) {
			return fmt.Errorf("a device-mapper target made the way go-luks2 makes its own did not get both its node and its "+
				"link in /dev/mapper within %v, so udev with device-mapper's rules does not make them here: go-luks2 would "+
				"make them itself, and they would stay after a removal by the kernel", p.patience)
		}
	}

	tried = true
	became, err := removeOrRetry(p.remove, p.target, p.interval)
	switch {
	case became == mayBeLive:
		return fmt.Errorf("removing the probe's target: %w", err)
	case err != nil:
		return fmt.Errorf("the probe's device-mapper target is gone, but it was not removed cleanly: %w", err)
	case became == wasGone:
		return errors.New("the probe's device-mapper target was gone before it was removed, so this host's /dev was not seen tidied")
	}
	return nil
}

func TestProbeDevTidying(t *testing.T) {
	const (
		number = 252<<8 | 7
		target = "bs-bsit1x0_probe with the UUID BSIT-PROBE-1"
		live   = "the target may still be live: " + target
	)
	type attempt struct {
		became removal
		err    error
	}
	errCreate := errors.New("device-mapper refused")
	errLeft := errors.New("these files of it are left: /dev/mapper/bs-bsit1x0_probe")
	errFirst := errors.New("the first removal failed")
	errSecond := errors.New("the second removal failed")
	for name, tc := range map[string]struct {
		create   error
		appears  int       // the look at which the files are there; 0 for never
		removals []attempt // what each removal gives; there are to be as many
		want     []string  // what the error says; none for no error
		wantNot  string    // what it does not say
	}{
		"its files come and go":         {appears: 1, removals: []attempt{{wasRemoved, nil}}},
		"its files come after a while":  {appears: 4, removals: []attempt{{wasRemoved, nil}}},
		"no target can be made":         {create: errCreate, want: []string{errCreate.Error()}},
		"its files never come":          {removals: []attempt{{wasRemoved, nil}}, want: []string{"did not get both its node and its link"}},
		"it is gone before its removal": {appears: 1, removals: []attempt{{wasGone, nil}}, want: []string{"gone before it was removed"}},

		"it is removed and its files stay": {appears: 1, removals: []attempt{{wasRemoved, errLeft}},
			want: []string{errLeft.Error()}, wantNot: live},
		"it is gone and its files stay": {appears: 1, removals: []attempt{{wasGone, errLeft}},
			want: []string{errLeft.Error()}, wantNot: live},
		"its files never came and one stays": {removals: []attempt{{wasRemoved, errLeft}},
			want: []string{"did not get both its node and its link", "removing the probe's target: " + errLeft.Error()}, wantNot: live},

		"the second removal succeeds": {appears: 1, removals: []attempt{{mayBeLive, errFirst}, {wasRemoved, nil}},
			want: []string{errFirst.Error()}, wantNot: live},
		"the second removal finds it gone": {appears: 1, removals: []attempt{{mayBeLive, errFirst}, {wasGone, nil}},
			want: []string{errFirst.Error()}, wantNot: live},
		"the second removal leaves its files": {appears: 1, removals: []attempt{{mayBeLive, errFirst}, {wasRemoved, errLeft}},
			want: []string{errFirst.Error(), errLeft.Error()}, wantNot: live},
		"both removals fail": {appears: 1, removals: []attempt{{mayBeLive, errFirst}, {mayBeLive, errSecond}},
			want: []string{live, errFirst.Error(), errSecond.Error()}},
		"its files never came and the second removal succeeds": {removals: []attempt{{mayBeLive, errFirst}, {wasRemoved, nil}},
			want: []string{"did not get both its node and its link", errFirst.Error()}, wantNot: live},
		"its files never came and both removals fail": {removals: []attempt{{mayBeLive, errFirst}, {mayBeLive, errSecond}},
			want: []string{"did not get both its node and its link", live, errFirst.Error(), errSecond.Error()}},
	} {
		t.Run(name, func(t *testing.T) {
			looks, removes := 0, 0
			err := probeDevTidying(devProbe{
				target: target,
				create: func() (uint64, error) { return number, tc.create },
				appeared: func(got uint64) bool {
					if got != number {
						t.Errorf("the files were looked for with the number %d, want %d", got, number)
					}
					looks++
					return tc.appears > 0 && looks >= tc.appears
				},
				remove: func() (removal, error) {
					removes++
					if removes > len(tc.removals) {
						return wasGone, nil
					}
					return tc.removals[removes-1].became, tc.removals[removes-1].err
				},
				patience: 20 * time.Millisecond,
				interval: time.Millisecond,
			})
			if removes != len(tc.removals) {
				t.Errorf("the target was removed %d times, want %d", removes, len(tc.removals))
			}
			if (err != nil) != (len(tc.want) > 0) {
				t.Fatalf("probeDevTidying = %v, want an error that says %q", err, tc.want)
			}
			for _, want := range tc.want {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("probeDevTidying = %v, want an error that says %q", err, want)
				}
			}
			if tc.wantNot != "" && strings.Contains(err.Error(), tc.wantNot) {
				t.Errorf("probeDevTidying = %v, which must not say %q", err, tc.wantNot)
			}
		})
	}
}
