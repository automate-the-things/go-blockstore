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
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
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

// probeTarget is what makeProbeTarget does on a host to make the target whose UUID is uuid.
type probeTarget struct {
	uuid string
	// create makes the target, with no table and suspended.
	create func() error
	// send makes one device-mapper request; the argument.Data_size bytes from argument on
	// are the request's.
	send func(request uintptr, argument *unix.DmIoctl) error
	// status gives the target with that UUID, or nil when there is none.
	status func() (*unix.DmIoctl, error)
	// cleanup removes the target after a failure; its error says that it could not.
	cleanup func() error
}

// makeProbeTarget creates a target, loads its table, resumes it and asks for its status, in
// that order, and returns its device number. The first step that fails is the last one, and
// the target is then removed. A create that fails has made nothing, and a target there may be
// under that UUID is then another's: it is left alone.
func makeProbeTarget(p probeTarget) (uint64, error) {
	if err := p.create(); err != nil {
		return 0, fmt.Errorf("creating it: %w", err)
	}
	number, err := func() (uint64, error) {
		load := zeroTableRequest(p.uuid, probeSectors)
		if err := p.send(unix.DM_TABLE_LOAD, &load.DmIoctl); err != nil {
			return 0, fmt.Errorf("loading its table: %w", err)
		}
		resume := resumeRequest(p.uuid)
		if err := p.send(unix.DM_DEV_SUSPEND, &resume); err != nil {
			return 0, fmt.Errorf("resuming it: %w", err)
		}
		status, err := p.status()
		if err != nil {
			return 0, err
		}
		if status == nil {
			return 0, errors.New("device-mapper has no target with the UUID " + p.uuid + " after making it")
		}
		return status.Dev, nil
	}()
	if err != nil {
		return 0, errors.Join(err, p.cleanup())
	}
	return number, nil
}

// probeSectors is the length of the probe's target, 1 MiB in sectors of 512 bytes.
const probeSectors = 1 << 20 / 512

// zeroTable is a request to load a table of one zero target: the kernel finds the target's
// specification Data_start bytes after the request's start, and its parameters after that.
type zeroTable struct {
	unix.DmIoctl
	spec       unix.DmTargetSpec
	parameters [8]byte // none: the NUL that ends them, filled up to the alignment of a specification
}

// zeroTableRequest is the request to load, for the target whose UUID is uuid, a read-only
// table of one zero target that is sectors long.
func zeroTableRequest(uuid string, sectors uint64) zeroTable {
	load := zeroTable{DmIoctl: targetRequest(uuid)}
	load.Data_size = uint32(unsafe.Sizeof(load))
	load.Data_start = uint32(unsafe.Offsetof(load.spec))
	load.Target_count = 1
	load.Flags = unix.DM_READONLY_FLAG
	load.spec.Length = sectors
	load.spec.Next = uint32(unsafe.Sizeof(load) - unsafe.Offsetof(load.spec))
	copy(load.spec.Target_type[:], "zero")
	return load
}

// resumeRequest is the request to resume the target whose UUID is uuid: a DM_DEV_SUSPEND
// without the flag that asks for a suspension.
func resumeRequest(uuid string) unix.DmIoctl {
	resume := targetRequest(uuid)
	resume.Data_start = unix.SizeofDmIoctl
	resume.Event_nr = udevPrimarySource
	return resume
}

func TestMakeProbeTarget(t *testing.T) {
	const (
		uuid   = "BSIT-PROBE-1"
		number = 252<<8 | 7
	)
	errStep := errors.New("device-mapper refused")
	errCleanup := errors.New("the target may still be live")
	for name, tc := range map[string]struct {
		fails   string // the step that fails; none for no failure
		gone    bool   // the status finds no target
		cleanup error
		steps   []string
		want    []string // what the error says; none for no error
	}{
		"every step succeeds": {steps: []string{"create", "load", "resume", "status"}},
		"the create fails": {fails: "create", steps: []string{"create"},
			want: []string{"creating it: " + errStep.Error()}},
		"the load fails": {fails: "load", steps: []string{"create", "load", "cleanup"},
			want: []string{"loading its table: " + errStep.Error()}},
		"the resume fails": {fails: "resume", steps: []string{"create", "load", "resume", "cleanup"},
			want: []string{"resuming it: " + errStep.Error()}},
		"the status fails": {fails: "status", steps: []string{"create", "load", "resume", "status", "cleanup"},
			want: []string{errStep.Error()}},
		"the status finds none": {gone: true, steps: []string{"create", "load", "resume", "status", "cleanup"},
			want: []string{"no target with the UUID " + uuid}},
		"the load and the cleanup fail": {fails: "load", cleanup: errCleanup, steps: []string{"create", "load", "cleanup"},
			want: []string{errStep.Error(), errCleanup.Error()}},
		"the resume and the cleanup fail": {fails: "resume", cleanup: errCleanup,
			steps: []string{"create", "load", "resume", "cleanup"}, want: []string{errStep.Error(), errCleanup.Error()}},
	} {
		t.Run(name, func(t *testing.T) {
			var steps []string
			step := func(name string) error {
				steps = append(steps, name)
				if name == tc.fails {
					return errStep
				}
				return nil
			}
			got, err := makeProbeTarget(probeTarget{
				uuid:   uuid,
				create: func() error { return step("create") },
				send: func(request uintptr, argument *unix.DmIoctl) error {
					if to := unix.ByteSliceToString(argument.Uuid[:]); to != uuid {
						t.Errorf("the request %#x has the UUID %q, want %q", request, to, uuid)
					}
					if argument.Name != ([unix.DM_NAME_LEN]byte{}) || argument.Dev != 0 {
						t.Errorf("the request %#x names its target by more than the UUID: name %q, device %d",
							request, unix.ByteSliceToString(argument.Name[:]), argument.Dev)
					}
					switch request {
					case unix.DM_TABLE_LOAD:
						return step("load")
					case unix.DM_DEV_SUSPEND:
						return step("resume")
					}
					t.Errorf("the request %#x was sent", request)
					return nil
				},
				status: func() (*unix.DmIoctl, error) {
					if err := step("status"); err != nil || tc.gone {
						return nil, err
					}
					return &unix.DmIoctl{Dev: number}, nil
				},
				cleanup: func() error { return errors.Join(step("cleanup"), tc.cleanup) },
			})
			if !slices.Equal(steps, tc.steps) {
				t.Errorf("the steps were %q, want %q", steps, tc.steps)
			}
			if len(tc.want) == 0 {
				if err != nil || got != number {
					t.Errorf("makeProbeTarget = %d, %v, want %d and no error", got, err, number)
				}
				return
			}
			if err == nil {
				t.Fatalf("makeProbeTarget = %d and no error, want an error that says %q", got, tc.want)
			}
			for _, want := range tc.want {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("makeProbeTarget = %v, want an error that says %q", err, want)
				}
			}
		})
	}
}

// The offsets are those of struct dm_ioctl and struct dm_target_spec in linux/dm-ioctl.h.
func TestProbeRequestBytes(t *testing.T) {
	const (
		uuid     = "BSIT-PROBE-1"
		header   = 312
		whole    = header + 40 + 8
		readOnly = 1 << 0
	)
	number := binary.NativeEndian
	request := func(size, targets, flags, event uint32) []byte {
		want := make([]byte, size)
		number.PutUint32(want[0:], 4) // the version, 4.0.0
		number.PutUint32(want[12:], size)
		number.PutUint32(want[16:], header) // where the table starts
		number.PutUint32(want[20:], targets)
		number.PutUint32(want[28:], flags)
		number.PutUint32(want[32:], event)
		copy(want[176:], uuid) // the 128 bytes before it are the name
		return want
	}

	load := zeroTableRequest(uuid, 2048)
	wantLoad := request(whole, 1, readOnly, 0)
	number.PutUint64(wantLoad[header+8:], 2048)
	number.PutUint32(wantLoad[header+20:], whole-header) // where a next specification would start
	copy(wantLoad[header+24:], "zero")
	if got := unsafe.Slice((*byte)(unsafe.Pointer(&load)), unsafe.Sizeof(load)); !bytes.Equal(got, wantLoad) {
		t.Errorf("the request to load the table is\n%x, want\n%x", got, wantLoad)
	}

	resume := resumeRequest(uuid)
	wantResume := request(header, 0, 0, 0x40<<16)
	if got := unsafe.Slice((*byte)(unsafe.Pointer(&resume)), unsafe.Sizeof(resume)); !bytes.Equal(got, wantResume) {
		t.Errorf("the request to resume the target is\n%x, want\n%x", got, wantResume)
	}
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
