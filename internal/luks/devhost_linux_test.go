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
	// create makes the target the way go-luks2 makes its own, and returns its device
	// number. When it fails it leaves nothing of the target.
	create func() (uint64, error)
	// appeared says whether the target's node and its link in /dev/mapper lead to number.
	appeared func(number uint64) bool
	// remove removes the target by its UUID and says whether there was one; it fails,
	// naming them, when files of the target stay in /dev.
	remove   func() (bool, error)
	patience time.Duration // how long the files may take to appear
	interval time.Duration // how often to look meanwhile
}

// probeDevTidying says whether this host gives a target its files in /dev and takes them
// away again when the kernel removes the target, by seeing it happen to a small target of
// its own. It removes that target whatever happens.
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
	removed := false
	defer func() {
		if !removed {
			if _, cleanup := p.remove(); cleanup != nil {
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

	removed = true
	there, err := p.remove()
	switch {
	case err != nil:
		return fmt.Errorf("a device-mapper target was removed by the kernel, and its files stayed in /dev: %w", err)
	case !there:
		return errors.New("the probe's device-mapper target was gone before it was removed, so this host's /dev was not seen tidied")
	}
	return nil
}

func TestProbeDevTidying(t *testing.T) {
	const number = 252<<8 | 7
	errCreate := errors.New("device-mapper refused")
	errLeft := errors.New("these files of it are left: /dev/mapper/bs-bsit1x0_probe")
	for name, tc := range map[string]struct {
		create  error
		appears int   // the look at which the files are there; 0 for never
		there   bool  // what the removal finds
		remove  error // what the removal fails with
		removes int   // how often the target is to be removed
		want    string
	}{
		"its files come and go":            {appears: 1, there: true, removes: 1},
		"its files come after a while":     {appears: 4, there: true, removes: 1},
		"no target can be made":            {create: errCreate, want: errCreate.Error()},
		"its files never come":             {there: true, removes: 1, want: "did not get both its node and its link"},
		"its files stay after its removal": {appears: 1, there: true, remove: errLeft, removes: 1, want: errLeft.Error()},
		"it is gone before its removal":    {appears: 1, removes: 1, want: "gone before it was removed"},
		"it cannot be removed after its files never came": {there: true, remove: errLeft, removes: 1,
			want: "removing the probe's target: " + errLeft.Error()},
	} {
		t.Run(name, func(t *testing.T) {
			looks, removes := 0, 0
			err := probeDevTidying(devProbe{
				create: func() (uint64, error) { return number, tc.create },
				appeared: func(got uint64) bool {
					if got != number {
						t.Errorf("the files were looked for with the number %d, want %d", got, number)
					}
					looks++
					return tc.appears > 0 && looks >= tc.appears
				},
				remove: func() (bool, error) {
					removes++
					return tc.there, tc.remove
				},
				patience: 20 * time.Millisecond,
				interval: time.Millisecond,
			})
			if removes != tc.removes {
				t.Errorf("the target was removed %d times, want %d", removes, tc.removes)
			}
			if (err != nil) != (tc.want != "") || err != nil && !strings.Contains(err.Error(), tc.want) {
				t.Errorf("probeDevTidying = %v, want an error that says %q", err, tc.want)
			}
		})
	}
}
