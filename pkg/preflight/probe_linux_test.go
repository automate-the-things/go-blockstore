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

//go:build linux

package preflight

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"unsafe"

	"github.com/jeremyhahn/go-luks2/pkg/dmcrypt"
	"golang.org/x/sys/unix"
)

// -----------------------------------------------------------------------------
// classification
// -----------------------------------------------------------------------------

// TestClassifyDeviceMapperOpen covers every errno open(2) can produce on the
// control node, including the ones that must land on CauseIndeterminate.
func TestClassifyDeviceMapperOpen(t *testing.T) {
	cases := map[string]struct {
		err  error
		want Cause
	}{
		"node absent in this namespace":     {unix.ENOENT, CauseDeviceMissing},
		"the file's own permissions refuse": {unix.EACCES, CauseDeviceNotReadable},
		"driver not loaded":                 {unix.ENXIO, CauseKernelUnsupported},
		"no such device":                    {unix.ENODEV, CauseKernelUnsupported},
		"an errno with no row":              {unix.EIO, CauseIndeterminate},
		"not an errno at all":               {errors.New("something else"), CauseIndeterminate},
	}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			got := classifyDeviceMapperOpen(tc.err, func() openWitness { return openWitnessWorks })
			if got.Cause != tc.want {
				t.Errorf("Cause = %q, want %q", got.Cause, tc.want)
			}
			if got.Capability != CapabilityDeviceMapper {
				t.Errorf("Capability = %q, want %q", got.Capability, CapabilityDeviceMapper)
			}
			if !strings.Contains(got.Probe, DeviceMapperControl) {
				t.Errorf("Probe does not name the control node: %q", got.Probe)
			}
		})
	}
}

// TestClassifyDeviceMapperIoctl covers the ioctl half.
//
// EACCES and EPERM are the important rows and they mean different things: the
// device-mapper handler's own capability check answers EACCES, a seccomp filter
// denying ioctl answers EPERM before the handler runs. Collapsing them sends an
// operator to grant a capability that is already held.
func TestClassifyDeviceMapperIoctl(t *testing.T) {
	cases := map[string]struct {
		err  error
		want Cause
	}{
		"CAP_SYS_ADMIN missing":          {unix.EACCES, CausePrivilegeMissing},
		"a seccomp filter refuses ioctl": {unix.EPERM, CauseSyscallBlocked},
		"no such syscall":                {unix.ENOSYS, CauseKernelUnsupported},
		"not the control node":           {unix.ENOTTY, CauseIndeterminate},
		"an unclassified errno":          {unix.EBADF, CauseIndeterminate},
		"not an errno at all":            {errors.New("something else"), CauseIndeterminate},
		"a wrapped known errno":          {wrapped(unix.EACCES), CausePrivilegeMissing},
		"a wrapped unknown errno":        {wrapped(unix.EIO), CauseIndeterminate},
	}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			if got := classifyDeviceMapperIoctl(tc.err).Cause; got != tc.want {
				t.Errorf("Cause = %q, want %q", got, tc.want)
			}
		})
	}
}

// TestClassifyDeviceMapperOpenEPERM is the refusal two opposite fixes produce.
//
// Codex blocked the first version of this for asserting the device cgroup
// outright: a seccomp rule can refuse the openat instead, and telling an
// operator to widen device access when the profile is the problem is a worse
// answer than saying so. The witness narrows it by opening a file this process
// created; where it cannot, the remedy names both.
func TestClassifyDeviceMapperOpenEPERM(t *testing.T) {
	cases := map[string]struct {
		witness    func() openWitness
		want       Cause
		wantDetail string
	}{
		"openat is refused outright, so it is a syscall filter": {
			func() openWitness { return openWitnessBlocked },
			CauseSyscallBlocked,
			"a syscall filter is refusing openat outright",
		},
		"openat works, so the device cgroup is the likely refusal": {
			func() openWitness { return openWitnessWorks },
			CauseDeviceAccessDenied,
			"not being refused wholesale",
		},
		"no witness, so the remedy must name both": {
			func() openWitness { return openWitnessUnknown },
			CauseDeviceAccessDenied,
			"could not be established",
		},
		"no witness function at all": {
			nil,
			CauseDeviceAccessDenied,
			"could not be established",
		},
	}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			got := classifyDeviceMapperOpen(unix.EPERM, tc.witness)
			if got.Cause != tc.want {
				t.Fatalf("Cause = %q, want %q", got.Cause, tc.want)
			}
			if !strings.Contains(got.Probe, tc.wantDetail) {
				t.Errorf("the finding does not record what the witness established: %q", got.Probe)
			}
			// Whatever the witness said, the remedy must never assert one fix
			// when the other is possible.
			if got.Cause == CauseDeviceAccessDenied && !strings.Contains(got.Remedy(), "seccomp") {
				t.Errorf("the device-access remedy does not mention the other possible fix:\n%s", got.Remedy())
			}
			if got.Cause == CauseDeviceAccessDenied && !strings.Contains(got.Remedy(), "--device") {
				t.Errorf("the device-access remedy does not name the device fix:\n%s", got.Remedy())
			}
		})
	}
}

// TestOpenWitnessAt drives the refusals a host that can open files cannot
// produce.
func TestOpenWitnessAt(t *testing.T) {
	cases := map[string]struct {
		openErr  error
		closeErr error
		want     openWitness
	}{
		"open succeeds":                      {nil, nil, openWitnessWorks},
		"open is refused by a filter":        {unix.EPERM, nil, openWitnessBlocked},
		"open fails for an unrelated reason": {unix.ENOENT, nil, openWitnessUnknown},
		"the descriptor will not close":      {nil, unix.EBADF, openWitnessUnknown},
	}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			got := openWitnessAt("/tmp/witness",
				func(string) (int, error) { return 7, tc.openErr },
				func(int) error { return tc.closeErr })
			if got != tc.want {
				t.Errorf("openWitnessAt = %v, want %v", got, tc.want)
			}
		})
	}
}

// TestLiveOpenWitness exercises the positive open test against the real kernel
// and checks it leaves nothing behind.
//
// "Nothing behind" is measured on the witness's OWN directories, not on a
// census of /tmp. Counting entries in a directory the whole machine writes to
// measures every other process as well: this test failed intermittently on an
// otherwise clean tree — measured on unmodified main, 3 runs in 10 — and one
// failure reported "-1 entries", an entry that DISAPPEARED, which no leak by
// this code could ever produce. A test whose subject is a shared resource
// reports the neighbours' activity as the subject's defect.
func TestLiveOpenWitness(t *testing.T) {
	// The witness names its directories with a fixed prefix, so its own leavings
	// are identifiable without counting anything else in the directory.
	const prefix = "go-blockstore-preflight-open-"
	witnessDirs := func() []string {
		t.Helper()
		entries, err := os.ReadDir(os.TempDir())
		if err != nil {
			t.Fatalf("reading %s: %v", os.TempDir(), err)
		}
		var mine []string
		for _, e := range entries {
			if strings.HasPrefix(e.Name(), prefix) {
				mine = append(mine, e.Name())
			}
		}
		return mine
	}

	before := witnessDirs()

	got := liveOpenWitness()
	// This process demonstrably opened files to get here, so a wholesale filter
	// is not in force and the answer cannot be "blocked".
	if got == openWitnessBlocked {
		t.Fatalf("liveOpenWitness = blocked in a process that is reading files")
	}
	if got != openWitnessWorks {
		t.Errorf("liveOpenWitness = %v, want openWitnessWorks", got)
	}

	after := witnessDirs()
	if len(after) != len(before) {
		t.Errorf("the witness left %v behind in %s, up from %v", after, os.TempDir(), before)
	}
}

// TestClassifyMount is the three-way split the remount probe exists to produce.
//
// EINVAL is the PASS — the request reached the kernel's own validation, which
// means it got past the security modules and the capability check. Reading it
// as a failure would make the guard refuse every correctly configured host.
func TestClassifyMount(t *testing.T) {
	witnessing := func(concluded capabilityWitness) func() capabilityWitness {
		return func() capabilityWitness { return concluded }
	}

	cases := map[string]struct {
		err      error
		witness  func() capabilityWitness
		wantPass bool
		want     Cause
	}{
		"rejected on its merits, so mount is permitted": {unix.EINVAL, witnessing(witnessHeld), true, ""},
		"outright success, which cannot occur":          {nil, witnessing(witnessHeld), true, ""},
		"a security module":                             {unix.EACCES, witnessing(witnessHeld), false, CauseLSMDenied},
		"the directory vanished":                        {unix.ENOENT, witnessing(witnessHeld), false, CauseIndeterminate},
		"not an errno at all":                           {errors.New("x"), witnessing(witnessHeld), false, CauseIndeterminate},

		// EPERM is the answer two independent mechanisms produce, so the
		// witness — not the errno — decides which remedy an operator is given.
		"EPERM with the capability demonstrably held is seccomp": {
			unix.EPERM, witnessing(witnessHeld), false, CauseSyscallBlocked,
		},
		"EPERM with the capability demonstrably absent is the capability": {
			unix.EPERM, witnessing(witnessNotHeld), false, CausePrivilegeMissing,
		},
		"EPERM with no witness is reported as ambiguous rather than guessed": {
			unix.EPERM, witnessing(witnessUnknown), false, CausePrivilegeOrPolicy,
		},
		"EPERM with no witness at all is ambiguous, not a pass": {
			unix.EPERM, nil, false, CausePrivilegeOrPolicy,
		},
	}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			got := classifyMount(tc.err, tc.witness)
			if tc.wantPass {
				if got != nil {
					t.Fatalf("classifyMount(%v) = %v, want a pass", tc.err, got)
				}
				return
			}
			if got == nil {
				t.Fatalf("classifyMount(%v) reported a pass", tc.err)
			}
			if got.Cause != tc.want {
				t.Errorf("Cause = %q, want %q", got.Cause, tc.want)
			}
		})
	}
}

// TestClassifyMountRemedyMatchesTheWitness is the point of the witness: the
// operator must be told to fix the mechanism that is actually broken.
//
// Codex found this on review of the first draft — every EPERM was reported as a
// missing capability, so a container that HELD CAP_SYS_ADMIN and had mount(2)
// denied by seccomp was told to grant a capability it already had.
func TestClassifyMountRemedyMatchesTheWitness(t *testing.T) {
	held := classifyMount(unix.EPERM, func() capabilityWitness { return witnessHeld })
	if strings.Contains(held.Remedy(), "--cap-add SYS_ADMIN") {
		t.Errorf("a seccomp denial was answered with a capability grant:\n%s", held.Remedy())
	}
	if !strings.Contains(held.Remedy(), "seccomp") {
		t.Errorf("a seccomp denial was not answered with a seccomp change:\n%s", held.Remedy())
	}

	absent := classifyMount(unix.EPERM, func() capabilityWitness { return witnessNotHeld })
	if !strings.Contains(absent.Remedy(), "--cap-add SYS_ADMIN") {
		t.Errorf("a missing capability was not answered with a capability grant:\n%s", absent.Remedy())
	}

	ambiguous := classifyMount(unix.EPERM, func() capabilityWitness { return witnessUnknown })
	remedy := ambiguous.Remedy()
	if !strings.Contains(remedy, "--cap-add SYS_ADMIN") || !strings.Contains(remedy, "seccomp") {
		t.Errorf("an unresolved EPERM did not name both mechanisms:\n%s", remedy)
	}
	if !strings.Contains(ambiguous.Probe, "could not be witnessed") {
		t.Errorf("the finding does not say the witness was unavailable: %q", ambiguous.Probe)
	}
}

// TestDeviceMapperWitness covers the positive capability test, including every
// answer that must NOT be read as "the capability is missing".
//
// The EACCES/EPERM split is the second finding Codex raised, and it is measured
// rather than argued: with the control node passed into a container as uid 0,
// removing CAP_SYS_ADMIN produces EACCES from the kernel's own check, while
// removing ioctl from the seccomp profile produces EPERM before that check runs.
// Treating EPERM as a missing capability would tell an operator who HOLDS
// CAP_SYS_ADMIN to grant it.
func TestDeviceMapperWitness(t *testing.T) {
	cases := map[string]struct {
		openErr    error
		versionErr error
		closeErr   error
		want       capabilityWitness
	}{
		"the ioctl succeeds, so the kernel confirms the capability":       {nil, nil, nil, witnessHeld},
		"an unclean probe is not evidence of a capability":                {nil, nil, unix.EBADF, witnessUnknown},
		"EACCES is the kernel's own capability check, so it disproves it": {nil, unix.EACCES, nil, witnessNotHeld},
		"EPERM is a seccomp filter, which proves nothing either way":      {nil, unix.EPERM, nil, witnessUnknown},
		"the control node is absent, which says nothing":                  {unix.ENOENT, nil, nil, witnessUnknown},
		"the control node cannot be opened, which says nothing":           {unix.EACCES, nil, nil, witnessUnknown},
		"the ioctl fails for an unrelated reason":                         {nil, unix.ENOTTY, nil, witnessUnknown},
	}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			closed := 0
			got := deviceMapperWitness(deviceMapperSteps{
				open:    func(string) (int, error) { return 7, tc.openErr },
				version: func(int) error { return tc.versionErr },
				close:   func(int) error { closed++; return tc.closeErr },
			})
			if got != tc.want {
				t.Errorf("deviceMapperWitness = %v, want %v", got, tc.want)
			}
			if tc.openErr == nil && closed != 1 {
				t.Errorf("the witness closed the descriptor %d times, want 1", closed)
			}
			if tc.openErr != nil && closed != 0 {
				t.Error("the witness closed a descriptor it never opened")
			}
		})
	}
}

// TestMountProbeDetailHoldsForEveryInconclusiveWitness covers each way the
// device-mapper witness ends without an answer. The control node opens in most
// of them, so the finding must not state that it was unreachable.
func TestMountProbeDetailHoldsForEveryInconclusiveWitness(t *testing.T) {
	cases := map[string]struct {
		openErr    error
		versionErr error
		closeErr   error
	}{
		"the control node does not open":      {openErr: unix.ENOENT},
		"the ioctl is filtered":               {versionErr: unix.EPERM},
		"the ioctl fails for another reason":  {versionErr: unix.ENOTTY},
		"the descriptor does not close clean": {closeErr: unix.EBADF},
	}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			got := classifyMount(unix.EPERM, func() capabilityWitness {
				return deviceMapperWitness(deviceMapperSteps{
					open:    func(string) (int, error) { return 7, tc.openErr },
					version: func(int) error { return tc.versionErr },
					close:   func(int) error { return tc.closeErr },
				})
			})
			if got == nil {
				t.Fatal("classifyMount(EPERM) reported a pass")
			}
			if got.Cause != CausePrivilegeOrPolicy {
				t.Fatalf("Cause = %q, want %q", got.Cause, CausePrivilegeOrPolicy)
			}
			if !strings.Contains(got.Probe, "was inconclusive") {
				t.Errorf("the finding does not say the check was inconclusive: %q", got.Probe)
			}
			if strings.Contains(got.Probe, "is not reachable") {
				t.Errorf("the finding states the control node is unreachable, which the witness did not establish: %q", got.Probe)
			}
		})
	}
}

// TestClassifyKeyring maps go-luks2's sentinels onto this package's causes and
// keeps an unrecognized keyring condition from being guessed at.
func TestClassifyKeyring(t *testing.T) {
	cases := map[string]struct {
		err      error
		wantPass bool
		want     Cause
	}{
		"available":                   {nil, true, ""},
		"seccomp":                     {dmcrypt.ErrKeyringBlocked, false, CauseSyscallBlocked},
		"kernel without CONFIG_KEYS":  {dmcrypt.ErrKeyringUnsupported, false, CauseKernelUnsupported},
		"quota":                       {dmcrypt.ErrKeyringQuotaExhausted, false, CauseResourceExhausted},
		"an anomaly go-luks2 reports": {dmcrypt.ErrKeyringKeyNotReleased, false, CauseIndeterminate},
		"something else entirely":     {errors.New("unrelated"), false, CauseIndeterminate},
		"a wrapped sentinel":          {wrapped(dmcrypt.ErrKeyringBlocked), false, CauseSyscallBlocked},
	}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			got := classifyKeyring(tc.err)
			if tc.wantPass {
				if got != nil {
					t.Fatalf("classifyKeyring(nil) = %v, want a pass", got)
				}
				return
			}
			if got == nil {
				t.Fatalf("classifyKeyring(%v) reported a pass", tc.err)
			}
			if got.Cause != tc.want {
				t.Errorf("Cause = %q, want %q", got.Cause, tc.want)
			}
			if got.Capability != CapabilityKernelKeyring {
				t.Errorf("Capability = %q, want %q", got.Capability, CapabilityKernelKeyring)
			}
		})
	}
}

// wrapped hides an error one layer down, the way a real call stack does.
func wrapped(err error) error { return &wrapper{err} }

type wrapper struct{ err error }

func (w *wrapper) Error() string { return "wrapped: " + w.err.Error() }
func (w *wrapper) Unwrap() error { return w.err }

// -----------------------------------------------------------------------------
// the probes, driven through their seams
// -----------------------------------------------------------------------------

// TestDeviceMapperProbeWithInjectedSteps drives every branch of the probe,
// including the ones no single host can produce.
func TestDeviceMapperProbeWithInjectedSteps(t *testing.T) {
	t.Run("everything works", func(t *testing.T) {
		closed := 0
		probe := deviceMapperProbe(deviceMapperSteps{
			open:    func(string) (int, error) { return 7, nil },
			version: func(fd int) error { return nil },
			close:   func(int) error { closed++; return nil },
		})
		if err := probe(context.Background()); err != nil {
			t.Fatalf("probe: %v", err)
		}
		if closed != 1 {
			t.Errorf("the descriptor was closed %d times, want 1", closed)
		}
	})

	t.Run("the node is visible but not usable", func(t *testing.T) {
		// The device-cgroup case: the container can SEE /dev/mapper/control and
		// may not use it. Measured — bind-mounting the node instead of passing
		// it with --device produces exactly this, and it is the one refusal
		// where granting a capability is guaranteed not to help.
		probe := deviceMapperProbe(deviceMapperSteps{
			open:      func(string) (int, error) { return -1, unix.EPERM },
			version:   func(int) error { t.Fatal("the ioctl ran after the open failed"); return nil },
			close:     func(int) error { t.Fatal("a descriptor was closed that was never opened"); return nil },
			openWorks: func() openWitness { return openWitnessWorks },
		})
		err := probe(context.Background())
		if !errors.Is(err, ErrDeviceAccessDenied) {
			t.Fatalf("probe = %v, want ErrDeviceAccessDenied", err)
		}
		if !strings.Contains(err.Error(), "--device /dev/mapper/control") {
			t.Errorf("the refusal does not name the fix: %v", err)
		}
		if strings.Contains(err.Error(), "Allow the syscall") {
			t.Errorf("a device-cgroup denial was answered with a seccomp change: %v", err)
		}
	})

	t.Run("the node cannot be opened", func(t *testing.T) {
		closed := 0
		probe := deviceMapperProbe(deviceMapperSteps{
			open:    func(string) (int, error) { return -1, unix.ENOENT },
			version: func(int) error { t.Fatal("the ioctl ran after the open failed"); return nil },
			close:   func(int) error { closed++; return nil },
		})
		if err := probe(context.Background()); !errors.Is(err, ErrDeviceMissing) {
			t.Fatalf("probe = %v, want ErrDeviceMissing", err)
		}
		if closed != 0 {
			t.Error("a descriptor was closed that was never opened")
		}
	})

	t.Run("the ioctl is denied", func(t *testing.T) {
		closed := 0
		probe := deviceMapperProbe(deviceMapperSteps{
			open:    func(string) (int, error) { return 7, nil },
			version: func(int) error { return unix.EACCES },
			close:   func(int) error { closed++; return nil },
		})
		err := probe(context.Background())
		if !errors.Is(err, ErrPrivilegeMissing) {
			t.Fatalf("probe = %v, want ErrPrivilegeMissing", err)
		}
		if closed != 1 {
			t.Errorf("the descriptor was closed %d times after a denied ioctl, want 1", closed)
		}
	})

	t.Run("the descriptor cannot be closed", func(t *testing.T) {
		probe := deviceMapperProbe(deviceMapperSteps{
			open:    func(string) (int, error) { return 7, nil },
			version: func(int) error { return nil },
			close:   func(int) error { return unix.EBADF },
		})
		if err := probe(context.Background()); !errors.Is(err, ErrIndeterminate) {
			t.Fatalf("probe = %v, want ErrIndeterminate: a probe that cannot account for what it opened is not evidence", err)
		}
	})

	t.Run("the context is already canceled", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		probe := deviceMapperProbe(deviceMapperSteps{
			open: func(string) (int, error) { t.Fatal("the probe ran with a canceled context"); return 0, nil },
		})
		if err := probe(ctx); !errors.Is(err, context.Canceled) {
			t.Fatalf("probe = %v, want it to carry context.Canceled", err)
		}
	})
}

// TestMountProbeWithInjectedSteps drives every branch, and checks the throwaway
// directory is removed on every one of them.
func TestMountProbeWithInjectedSteps(t *testing.T) {
	cases := map[string]struct {
		remount  error
		wantPass bool
		wantIs   error
	}{
		"permitted":           {unix.EINVAL, true, nil},
		"capability missing":  {unix.EPERM, false, ErrPrivilegeMissing},
		"security module":     {unix.EACCES, false, ErrLSMDenied},
		"an unexpected errno": {unix.EIO, false, ErrIndeterminate},
	}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			removed := ""
			probe := mountProbe(mountSteps{
				tempDir: func() (string, error) { return "/tmp/probe-target", nil },
				remount: func(string) error { return tc.remount },
				remove:  func(path string) error { removed = path; return nil },
				witness: func() capabilityWitness { return witnessNotHeld },
			})

			err := probe(context.Background())
			if tc.wantPass && err != nil {
				t.Fatalf("probe = %v, want a pass", err)
			}
			if !tc.wantPass && !errors.Is(err, tc.wantIs) {
				t.Fatalf("probe = %v, want %v", err, tc.wantIs)
			}
			if removed != "/tmp/probe-target" {
				t.Errorf("the throwaway directory was not removed (removed %q)", removed)
			}
		})
	}

	t.Run("the throwaway directory cannot be created", func(t *testing.T) {
		probe := mountProbe(mountSteps{
			tempDir: func() (string, error) { return "", unix.EROFS },
			remount: func(string) error { t.Fatal("the remount ran without a target"); return nil },
			remove:  func(string) error { t.Fatal("something was removed that was never created"); return nil },
		})
		if err := probe(context.Background()); !errors.Is(err, ErrIndeterminate) {
			t.Fatalf("probe = %v, want ErrIndeterminate", err)
		}
	})

	t.Run("the throwaway directory cannot be removed", func(t *testing.T) {
		probe := mountProbe(mountSteps{
			tempDir: func() (string, error) { return "/tmp/probe-target", nil },
			remount: func(string) error { return unix.EINVAL },
			remove:  func(string) error { return unix.EBUSY },
		})
		err := probe(context.Background())
		if !errors.Is(err, ErrIndeterminate) {
			t.Fatalf("probe = %v, want ErrIndeterminate: an artifact this probe left behind turns a pass into an unfinished check", err)
		}
		if !strings.Contains(err.Error(), "/tmp/probe-target") {
			t.Errorf("the failure does not name the artifact left behind: %v", err)
		}
	})

	t.Run("a refusal outranks a failed cleanup", func(t *testing.T) {
		probe := mountProbe(mountSteps{
			tempDir: func() (string, error) { return "/tmp/probe-target", nil },
			remount: func(string) error { return unix.EPERM },
			remove:  func(string) error { return unix.EBUSY },
			witness: func() capabilityWitness { return witnessNotHeld },
		})
		if err := probe(context.Background()); !errors.Is(err, ErrPrivilegeMissing) {
			t.Fatalf("probe = %v, want the capability refusal rather than the cleanup failure", err)
		}
	})

	t.Run("the context is already canceled", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		probe := mountProbe(mountSteps{
			tempDir: func() (string, error) { t.Fatal("the probe ran with a canceled context"); return "", nil },
		})
		if err := probe(ctx); !errors.Is(err, context.Canceled) {
			t.Fatalf("probe = %v, want it to carry context.Canceled", err)
		}
	})
}

// TestKeyringProbeWithAnInjectedCheck drives the delegation, including the
// interface trap that made a passing check panic.
func TestKeyringProbeWithAnInjectedCheck(t *testing.T) {
	t.Run("available", func(t *testing.T) {
		if err := keyringProbe(func(context.Context) error { return nil })(context.Background()); err != nil {
			t.Fatalf("probe = %v, want a pass", err)
		}
	})

	t.Run("a pass is a true nil, not a typed one", func(t *testing.T) {
		// The regression: returning classifyKeyring's *CapabilityError directly
		// boxes a nil pointer in a non-nil error, which panics when rendered.
		err := keyringProbe(func(context.Context) error { return nil })(context.Background())
		if err != nil {
			t.Fatalf("probe = %v (%T), want an untyped nil", err, err)
		}
	})

	t.Run("blocked by seccomp", func(t *testing.T) {
		err := keyringProbe(func(context.Context) error { return dmcrypt.ErrKeyringBlocked })(context.Background())
		if !errors.Is(err, ErrSyscallBlocked) {
			t.Fatalf("probe = %v, want ErrSyscallBlocked", err)
		}
		if !strings.Contains(err.Error(), "seccomp") {
			t.Errorf("the refusal does not mention seccomp, which is the remedy: %v", err)
		}
		// Asserted HERE as well as in the live test, because the live test can
		// only reach this branch on a host where the keyring is actually
		// blocked — and a property that is only checked on some machines is a
		// property that goes red in CI and green on a desk.
		requireNamesTheStorageComponent(t, err)
	})

	t.Run("the context is already canceled", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		probe := keyringProbe(func(context.Context) error { t.Fatal("the check ran with a canceled context"); return nil })
		if err := probe(ctx); !errors.Is(err, context.Canceled) {
			t.Fatalf("probe = %v, want it to carry context.Canceled", err)
		}
	})
}

// TestDeviceMapperVersionOnADescriptorThatIsNotTheControlNode exercises the
// real ioctl against a descriptor this test owns.
//
// It is how the syscall itself gets covered on a machine where the control node
// cannot be opened: the dm_ioctl header is populated and the ioctl is issued for
// real, and a regular file answers ENOTTY — "this descriptor does not take this
// ioctl" — which is exactly the answer that must NOT be read as a capability
// problem. The path where the ioctl succeeds needs the control node and is
// covered by scripts/preflight-container-matrix.sh.
func TestDeviceMapperVersionOnADescriptorThatIsNotTheControlNode(t *testing.T) {
	path := filepath.Join(t.TempDir(), "not-a-device")
	if err := os.WriteFile(path, []byte("x"), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatalf("opening a file this test just created: %v", err)
	}
	defer func() { _ = unix.Close(fd) }()

	err = deviceMapperVersion(fd)
	if err == nil {
		t.Fatal("a regular file answered the device-mapper version ioctl")
	}
	if !errors.Is(err, unix.ENOTTY) {
		t.Fatalf("deviceMapperVersion = %v, want ENOTTY", err)
	}
	if got := classifyDeviceMapperIoctl(err).Cause; got != CauseIndeterminate {
		t.Errorf("Cause = %q, want %q: a descriptor that is not the control node is not a privilege problem", got, CauseIndeterminate)
	}
}

// -----------------------------------------------------------------------------
// the live probes, against this kernel
// -----------------------------------------------------------------------------

// environment is what an INDEPENDENT measurement says this process can do.
//
// It is the oracle the live probes are judged against. Reading capability bits
// is exactly what a guard must not do — but it is exactly what a test SHOULD do
// to check the guard, because it is a second, unrelated source of truth for the
// same fact. The probes attempt the operation; the oracle reads /proc; they have
// to agree.
type environment struct {
	hasCapSysAdmin   bool
	inUserNamespace  bool
	dmControlOpenErr error
	keyringErr       error
}

// capSysAdmin is bit 21 of the capability bitmask.
const capSysAdmin = 21

func measureEnvironment(t *testing.T) environment {
	t.Helper()

	status, err := os.ReadFile("/proc/self/status")
	if err != nil {
		t.Fatalf("reading /proc/self/status, which this test needs as its oracle: %v", err)
	}
	var effective uint64
	for _, line := range strings.Split(string(status), "\n") {
		if !strings.HasPrefix(line, "CapEff:") {
			continue
		}
		effective, err = strconv.ParseUint(strings.TrimSpace(strings.TrimPrefix(line, "CapEff:")), 16, 64)
		if err != nil {
			t.Fatalf("parsing CapEff from /proc/self/status: %v", err)
		}
	}

	// A user namespace makes CapEff a statement about THAT namespace, while the
	// kernel checks device-mapper and mount against the initial one. The
	// identity map is what says there is no such indirection.
	uidMap, err := os.ReadFile("/proc/self/uid_map")
	if err != nil {
		t.Fatalf("reading /proc/self/uid_map: %v", err)
	}
	inUserNS := strings.Join(strings.Fields(string(uidMap)), " ") != "0 0 4294967295"

	env := environment{
		hasCapSysAdmin:  effective&(1<<capSysAdmin) != 0,
		inUserNamespace: inUserNS,
		keyringErr:      dmcrypt.CheckKeyring(context.Background()),
	}

	fd, openErr := unix.Open(DeviceMapperControl, unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if openErr == nil {
		_ = unix.Close(fd)
	}
	env.dmControlOpenErr = openErr

	t.Logf("environment: CAP_SYS_ADMIN=%v userns=%v %s open=%v keyring=%v",
		env.hasCapSysAdmin, env.inUserNamespace, DeviceMapperControl, env.dmControlOpenErr, env.keyringErr)
	return env
}

// TestLiveDeviceMapperProbeAgreesWithTheEnvironment is the two-sided test on a
// real kernel: the probe must refuse where an independent measurement says the
// operation cannot work, and must NOT refuse where it says it can.
//
// The second half is the one that matters. A guard that refuses everything
// passes every test that only checks refusals.
func TestLiveDeviceMapperProbeAgreesWithTheEnvironment(t *testing.T) {
	env := measureEnvironment(t)
	err := deviceMapperProbe(liveDeviceMapperSteps())(context.Background())

	switch {
	case errors.Is(env.dmControlOpenErr, unix.ENOENT):
		if !errors.Is(err, ErrDeviceMissing) {
			t.Fatalf("the control node does not exist and the probe said %v, want ErrDeviceMissing", err)
		}
	case errors.Is(env.dmControlOpenErr, unix.EACCES):
		// The node's own permissions. Not a capability, and not a policy: a
		// process that is not uid 0 and holds no CAP_DAC_OVERRIDE is refused
		// here before the kernel consults anything else.
		if !errors.Is(err, ErrDeviceNotReadable) {
			t.Fatalf("the control node refused the open with EACCES and the probe said %v, want ErrDeviceNotReadable", err)
		}
		if strings.Contains(err.Error(), "--cap-add SYS_ADMIN") {
			t.Errorf("a file-permission denial was answered with a capability grant: %v", err)
		}
	case errors.Is(env.dmControlOpenErr, unix.EPERM):
		if !errors.Is(err, ErrDeviceAccessDenied) {
			t.Fatalf("the control node refused the open with EPERM and the probe said %v, want ErrDeviceAccessDenied", err)
		}
	case env.dmControlOpenErr != nil:
		if err == nil {
			t.Fatalf("the control node could not be opened (%v) and the probe passed", env.dmControlOpenErr)
		}
	case !env.hasCapSysAdmin:
		// The node opens, so the refusal has to come from the ioctl.
		if !errors.Is(err, ErrPrivilegeMissing) {
			t.Fatalf("CAP_SYS_ADMIN is absent and the probe said %v, want ErrPrivilegeMissing", err)
		}
	case env.inUserNamespace:
		// CapEff describes a namespace the device-mapper ioctl does not consult,
		// so either answer is consistent; all that is required is that it is a
		// classified one.
		requireClassified(t, err)
	default:
		if err != nil {
			t.Fatalf("the control node opens and CAP_SYS_ADMIN is held, so device-mapper works here, but the probe refused: %v", err)
		}
	}
}

// TestLiveMountProbeAgreesWithTheEnvironment is the same two-sided check for
// mount(2), with the third mechanism included: a security module can deny it
// even where the capability is held, which was measured on Docker's default
// AppArmor profile.
func TestLiveMountProbeAgreesWithTheEnvironment(t *testing.T) {
	env := measureEnvironment(t)
	err := mountProbe(liveMountSteps())(context.Background())

	switch {
	case !env.hasCapSysAdmin && env.dmControlOpenErr == nil:
		// The capability is absent AND the witness is available, so the probe
		// has everything it needs to name the capability specifically.
		if !errors.Is(err, ErrPrivilegeMissing) {
			t.Fatalf("CAP_SYS_ADMIN is absent and witnessable, and the mount probe said %v, want ErrPrivilegeMissing", err)
		}
	case !env.hasCapSysAdmin:
		// The capability is absent and the control node is out of reach, so
		// EPERM cannot be attributed. The probe must refuse and say so — and
		// must NOT claim the capability is held.
		if err == nil {
			t.Fatal("CAP_SYS_ADMIN is absent and the mount probe passed")
		}
		if errors.Is(err, ErrSyscallBlocked) {
			t.Fatalf("the probe claimed the capability is held with no witness for it: %v", err)
		}
		if !errors.Is(err, ErrPrivilegeOrPolicy) && !errors.Is(err, ErrPrivilegeMissing) && !errors.Is(err, ErrLSMDenied) {
			t.Fatalf("the mount probe said %v, want the capability, the ambiguity, or an LSM denial", err)
		}
	case env.inUserNamespace:
		requireClassified(t, err)
	default:
		// The capability is held in the initial namespace. mount(2) is then
		// permitted, or denied by a security module, or denied by a seccomp
		// filter — never reported as a MISSING capability, which is the
		// misclassification the witness exists to prevent.
		if errors.Is(err, ErrPrivilegeMissing) {
			t.Fatalf("CAP_SYS_ADMIN is held and the probe reported it missing: %v", err)
		}
		if err != nil && !errors.Is(err, ErrLSMDenied) && !errors.Is(err, ErrSyscallBlocked) {
			t.Fatalf("CAP_SYS_ADMIN is held and the mount probe said %v; the legitimate refusals here are an LSM denial or a seccomp denial", err)
		}
	}
}

// TestLiveDeviceMapperWitnessAgreesWithTheEnvironment checks the positive
// capability test itself against an independent reading, in both directions.
func TestLiveDeviceMapperWitnessAgreesWithTheEnvironment(t *testing.T) {
	env := measureEnvironment(t)
	got := deviceMapperWitness(liveDeviceMapperSteps())

	switch {
	case env.dmControlOpenErr != nil:
		if got != witnessUnknown {
			t.Fatalf("the control node could not be opened (%v) and the witness concluded %v; neither absence nor a permission denial on the NODE says anything about CAP_SYS_ADMIN", env.dmControlOpenErr, got)
		}
	case env.hasCapSysAdmin && !env.inUserNamespace:
		if got != witnessHeld {
			t.Fatalf("CAP_SYS_ADMIN is held and the node opens, and the witness concluded %v, want witnessHeld", got)
		}
	case !env.hasCapSysAdmin:
		if got == witnessHeld {
			t.Fatalf("CAP_SYS_ADMIN is absent and the witness concluded it is held")
		}
	}
}

// TestLiveKeyringProbeAgreesWithGoLuks2 checks the delegation is faithful: this
// package must reach exactly the same verdict as the library that owns the
// keyring, on whatever machine the test runs.
func TestLiveKeyringProbeAgreesWithGoLuks2(t *testing.T) {
	env := measureEnvironment(t)
	err := keyringProbe(dmcrypt.CheckKeyring)(context.Background())

	if (env.keyringErr == nil) != (err == nil) {
		t.Fatalf("go-luks2 says %v and the probe says %v; the verdicts must match", env.keyringErr, err)
	}
	if err == nil {
		return
	}
	requireClassified(t, err)
	requireNamesTheStorageComponent(t, err)
}

// requireNamesTheStorageComponent checks the refusal says WHOSE requirement this
// is, which is the whole point of the privilege-separated deployment: the
// workload container needs none of it.
//
// The comparison is case-insensitive on purpose. The first version of this was
// a case-sensitive Contains for "storage component" against a remedy that says
// "STORAGE component" for emphasis — so it asserted the message's typography
// rather than its content, and it could only fail where the keyring is actually
// blocked, which this developer's host cannot produce. It went green locally and
// red in CI. The property is worth asserting; the casing is not.
func requireNamesTheStorageComponent(t *testing.T, err error) {
	t.Helper()
	if !strings.Contains(strings.ToLower(err.Error()), "storage component") {
		t.Errorf("the refusal does not say which component the requirement belongs to: %v", err)
	}
}

// TestLiveProbesLeaveNothingBehind is the cleanup requirement, measured rather
// than asserted: a probe that leaves a key, a mapping or a directory behind is
// a bug, and this repository has already been bitten by test code that damaged
// host state.
func TestLiveProbesLeaveNothingBehind(t *testing.T) {
	tempEntries := func() []string {
		entries, err := os.ReadDir(os.TempDir())
		if err != nil {
			t.Fatalf("reading %s: %v", os.TempDir(), err)
		}
		var ours []string
		for _, entry := range entries {
			if strings.HasPrefix(entry.Name(), "go-blockstore-preflight-") {
				ours = append(ours, filepath.Join(os.TempDir(), entry.Name()))
			}
		}
		return ours
	}

	// luksKeys counts LIVE keyring entries this stack could have created.
	//
	// The distinction between live and revoked is the whole measurement, and it
	// was found by making it. /proc/keys keeps showing a revoked key as a
	// tombstone — flags "IR-Q---", state "expd" — until the kernel's key
	// garbage collector runs on its own timer, so a naive count reports a leak
	// after every successful probe. Revoking a logon key frees its payload
	// immediately (the kernel runs the key type's revoke method there, which
	// releases the bytes), so a tombstone holds no key material and the entry
	// is already unresolvable: go-luks2 confirms that by searching for it. What
	// would be a real leak is an entry WITHOUT the revoked flag, which is what
	// this counts.
	//
	// Where /proc/keys cannot be read the count is zero on both sides, so the
	// comparison stays honest rather than turning into a hidden pass.
	luksKeys := func() int {
		raw, err := os.ReadFile("/proc/keys")
		if err != nil {
			return 0
		}
		count := 0
		for _, line := range strings.Split(string(raw), "\n") {
			fields := strings.Fields(line)
			if len(fields) < 9 || fields[7] != "logon" || !strings.HasPrefix(fields[8], "luks2:") {
				continue
			}
			// R revoked, D dead, i invalidated — all of them past tense.
			if strings.ContainsAny(fields[1], "RDi") {
				continue
			}
			count++
		}
		return count
	}

	beforeDirs, beforeKeys := len(tempEntries()), luksKeys()

	for _, probe := range []Probe{
		deviceMapperProbe(liveDeviceMapperSteps()),
		mountProbe(liveMountSteps()),
		keyringProbe(dmcrypt.CheckKeyring),
	} {
		_ = probe(context.Background())
	}

	if leftovers := tempEntries(); len(leftovers) != beforeDirs {
		t.Errorf("the probes left %d throwaway directories behind: %v", len(leftovers)-beforeDirs, leftovers)
	}
	if after := luksKeys(); after != beforeKeys {
		t.Errorf("the probes left %d live keys in the kernel keyring", after-beforeKeys)
	}
}

// TestLiveProbesAreDeterministic checks running the guard twice reaches the same
// verdict. A check whose answer moves between runs cannot be the thing a
// deployment is gated on.
func TestLiveProbesAreDeterministic(t *testing.T) {
	for _, capability := range New().Capabilities() {
		t.Run(string(capability), func(t *testing.T) {
			first := Check(context.Background(), capability)
			second := Check(context.Background(), capability)

			if (first == nil) != (second == nil) {
				t.Fatalf("two runs disagreed: %v then %v", first, second)
			}
			if first != nil && first.Error() != second.Error() {
				t.Errorf("two runs produced different messages:\n%v\n%v", first, second)
			}
		})
	}
}

// requireClassified is the fail-closed invariant that holds in every
// environment: a refusal is always a *CapabilityError with a cause that has a
// remedy, never a bare error.
func requireClassified(t *testing.T, err error) {
	t.Helper()
	if err == nil {
		return
	}
	var typed *CapabilityError
	if !errors.As(err, &typed) {
		t.Fatalf("the probe returned %T (%v); every refusal must be a *CapabilityError", err, err)
	}
	if typed.Cause == "" {
		t.Error("the refusal carries no cause, so it has no remedy")
	}
	if typed.Probe == "" {
		t.Error("the refusal does not say what was probed")
	}
	if typed.Remedy() == "" {
		t.Error("the refusal carries no remedy")
	}
}

// -----------------------------------------------------------------------------
// CAP_NET_ADMIN and the DRBD control interface
// -----------------------------------------------------------------------------

// TestACanceledProbeNamesItself: every probe refuses a canceled context with its own capability and wording.
func TestACanceledProbeNamesItself(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	cases := map[Capability]struct {
		probe Probe
		want  string
	}{
		CapabilityDeviceMapper:  {deviceMapperProbe(deviceMapperSteps{}), "starting the device-mapper probe"},
		CapabilityMount:         {mountProbe(mountSteps{}), "starting the mount probe"},
		CapabilityKernelKeyring: {keyringProbe(nil), "starting the kernel-keyring probe"},
		CapabilityNetAdmin:      {netAdminProbe(netAdminSteps{}), "starting the CAP_NET_ADMIN probe"},
		CapabilityDRBDControl:   {drbdControlProbe(drbdControlSteps{}), "starting the DRBD control-interface probe"},
	}
	for capability, tc := range cases {
		t.Run(string(capability), func(t *testing.T) {
			var got *CapabilityError
			if err := tc.probe(ctx); !errors.As(err, &got) {
				t.Fatalf("probe = %v, want a *CapabilityError", err)
			}
			if got.Capability != capability || got.Cause != CauseIndeterminate || got.Probe != tc.want {
				t.Errorf("probe = %q, %q, %q; want %q, %q, %q",
					got.Capability, got.Cause, got.Probe, capability, CauseIndeterminate, tc.want)
			}
			if !errors.Is(got, context.Canceled) {
				t.Errorf("probe = %v, want it to carry context.Canceled", got)
			}
		})
	}
}

// TestTheNewProbesReturnATrueNilOnSuccess is a regression test for a trap this
// package has now hit twice: a probe that returns a *CapabilityError directly
// hands back a non-nil error holding a nil pointer on the success path, which
// is neither a pass nor renderable.
//
// The Checker has a backstop for it, but a probe called directly does not, and
// these two were written with the bug. Their own tests found it.
func TestTheNewProbesReturnATrueNilOnSuccess(t *testing.T) {
	netAdmin := netAdminProbe(netAdminSteps{
		privileged: func(string) error { return unix.EOPNOTSUPP },
		witness:    func(string) error { return unix.EOPNOTSUPP },
	})
	if err := netAdmin(context.Background()); err != nil {
		t.Errorf("the net-admin probe returned %v (%T) on success, want an untyped nil", err, err)
	}

	drbd := drbdControlProbe(drbdControlSteps{family: func(string) error { return nil }})
	if err := drbd(context.Background()); err != nil {
		t.Errorf("the drbd-control probe returned %v (%T) on success, want an untyped nil", err, err)
	}
}

// TestClassifyNetAdmin is the three-way split the ethtool witness produces.
//
// EPERM is the answer BOTH a missing CAP_NET_ADMIN and a filtered ioctl give,
// so it is decided by whether an UNPRIVILEGED read on the same path got
// through — not by picking the likelier cause. Measured 2026-09-02: on
// loopback the privileged read answers EOPNOTSUPP when the capability is held
// and EPERM when it is not, while the unprivileged read answers EOPNOTSUPP in
// both cases because it reaches the driver without the capability.
func TestClassifyNetAdmin(t *testing.T) {
	answering := func(err error) func() error { return func() error { return err } }

	cases := map[string]struct {
		err      error
		witness  func() error
		wantPass bool
		want     Cause
	}{
		"the driver was reached, so the capability is held": {
			unix.EOPNOTSUPP, answering(unix.EOPNOTSUPP), true, "",
		},
		"an outright success is also the capability being held": {
			nil, answering(unix.EOPNOTSUPP), true, "",
		},
		"refused, and the unprivileged read got through": {
			unix.EPERM, answering(unix.EOPNOTSUPP), false, CausePrivilegeMissing,
		},
		"refused, and the unprivileged read got through with nil": {
			unix.EPERM, answering(nil), false, CausePrivilegeMissing,
		},
		"refused, and the unprivileged read was refused too": {
			unix.EPERM, answering(unix.EPERM), false, CauseSyscallBlocked,
		},
		"refused, and the socket could not even be created": {
			unix.EPERM, answering(os.NewSyscallError("socket", unix.EPERM)), false, CauseSyscallBlocked,
		},
		"an errno neither case explains": {
			unix.EIO, answering(unix.EOPNOTSUPP), false, CauseIndeterminate,
		},
	}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			got := classifyNetAdmin(tc.err, tc.witness)
			if tc.wantPass {
				if got != nil {
					t.Fatalf("classifyNetAdmin(%v) = %v, want a pass", tc.err, got)
				}
				return
			}
			if got == nil {
				t.Fatalf("classifyNetAdmin(%v) reported a pass", tc.err)
			}
			if got.Cause != tc.want {
				t.Errorf("Cause = %q, want %q", got.Cause, tc.want)
			}
			if got.Capability != CapabilityNetAdmin {
				t.Errorf("Capability = %q, want %q", got.Capability, CapabilityNetAdmin)
			}
		})
	}
}

// TestNetAdminWitnessTellsAFilterFromAnInconclusiveRead: only the errnos a
// filter answers with name a filter, and the witness's error is kept either way.
func TestNetAdminWitnessTellsAFilterFromAnInconclusiveRead(t *testing.T) {
	for witness, want := range map[unix.Errno]Cause{
		unix.EPERM:   CauseSyscallBlocked,
		unix.EACCES:  CauseSyscallBlocked,
		unix.ENOSYS:  CauseSyscallBlocked,
		unix.EMFILE:  CauseIndeterminate,
		unix.ENFILE:  CauseIndeterminate,
		unix.ENOMEM:  CauseIndeterminate,
		unix.ENOBUFS: CauseIndeterminate,
		unix.EIO:     CauseIndeterminate,
		unix.ENODEV:  CauseIndeterminate,
	} {
		t.Run(unix.ErrnoName(witness), func(t *testing.T) {
			got := classifyNetAdmin(unix.EPERM, func() error { return witness })
			if got == nil {
				t.Fatal("classifyNetAdmin(EPERM) reported a pass")
			}
			if got.Cause != want {
				t.Errorf("Cause = %q, want %q", got.Cause, want)
			}
			if !errors.Is(got, unix.EPERM) {
				t.Errorf("the finding lost the refusal of the privileged read: %v", got)
			}
			if !errors.Is(got, witness) {
				t.Errorf("the finding lost the error of the unprivileged read: %v", got)
			}
			if blames := strings.Contains(got.Probe, "points to a filter"); blames != (want == CauseSyscallBlocked) {
				t.Errorf("the finding blames a filter = %v for cause %q: %q", blames, want, got.Probe)
			}
			if strings.Contains(got.Error(), "\n") {
				t.Errorf("the finding is not one line: %q", got.Error())
			}
		})
	}
}

// TestNetAdminRemedyMatchesTheWitness is the point of the witness: an operator
// must be told to fix the mechanism that is actually broken.
func TestNetAdminRemedyMatchesTheWitness(t *testing.T) {
	missing := classifyNetAdmin(unix.EPERM, func() error { return unix.EOPNOTSUPP })
	if !strings.Contains(missing.Remedy(), "--cap-add NET_ADMIN") {
		t.Errorf("a missing capability was not answered with the capability grant:\n%s", missing.Remedy())
	}
	if !strings.Contains(missing.Remedy(), "CAP_SYS_ADMIN does NOT confer it") {
		t.Errorf("the remedy does not say the two capabilities are independent:\n%s", missing.Remedy())
	}

	filtered := classifyNetAdmin(unix.EPERM, func() error { return unix.EPERM })
	if strings.Contains(filtered.Remedy(), "--cap-add NET_ADMIN;") {
		t.Errorf("a filtered syscall was answered with a capability grant:\n%s", filtered.Remedy())
	}
	if !strings.Contains(filtered.Remedy(), "seccomp") {
		t.Errorf("a filtered syscall was not answered with a profile change:\n%s", filtered.Remedy())
	}
}

// TestNetAdminProbeDetailMatchesTheReads keeps the finding to what the two
// reads show: each opens a socket of its own, EOPNOTSUPP counts as reaching the
// driver without the read succeeding, and a witness can fail without a refusal.
func TestNetAdminProbeDetailMatchesTheReads(t *testing.T) {
	cases := map[string]struct {
		witness error
		want    string
		cause   Cause
		kept    error
	}{
		"the driver has no answer to give": {unix.EOPNOTSUPP, "reached the driver", CausePrivilegeMissing, unix.EPERM},
		"the read succeeds":                {nil, "reached the driver", CausePrivilegeMissing, unix.EPERM},
		"the read is refused":              {unix.EPERM, "did not reach the driver either", CauseSyscallBlocked, unix.EPERM},
		"no socket could be made":          {unix.EMFILE, "failed as well", CauseIndeterminate, unix.EMFILE},
		"the read fails with an I/O error": {unix.EIO, "failed as well", CauseIndeterminate, unix.EIO},
	}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			got := classifyNetAdmin(unix.EPERM, func() error { return tc.witness })
			if got == nil {
				t.Fatal("classifyNetAdmin(EPERM) reported a pass")
			}
			if !strings.Contains(got.Probe, tc.want) {
				t.Errorf("the finding does not say the unprivileged read %q: %q", tc.want, got.Probe)
			}
			if got.Cause != tc.cause {
				t.Errorf("Cause = %q, want %q", got.Cause, tc.cause)
			}
			if !errors.Is(got, tc.kept) {
				t.Errorf("the finding does not keep %v: %v", tc.kept, got)
			}
			if tc.cause != CauseSyscallBlocked && strings.Contains(got.Probe, "did not reach the driver") {
				t.Errorf("the finding names a stage that %v does not show: %q", tc.witness, got.Probe)
			}
			if strings.Contains(got.Probe, "same socket") {
				t.Errorf("the finding says the two reads share a socket: %q", got.Probe)
			}
		})
	}
}

// TestIsEthtoolReachable pins what counts as the witness having got through.
func TestIsEthtoolReachable(t *testing.T) {
	cases := map[string]struct {
		err  error
		want bool
	}{
		"loopback implements no driver info, which means the driver was reached": {unix.EOPNOTSUPP, true},
		"an outright success":            {nil, true},
		"refused by a filter":            {unix.EPERM, false},
		"the socket could not be made":   {errors.New("socket: refused"), false},
		"any other errno is unreachable": {unix.EIO, false},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			if got := isEthtoolReachable(tc.err); got != tc.want {
				t.Errorf("isEthtoolReachable(%v) = %v, want %v", tc.err, got, tc.want)
			}
		})
	}
}

// TestNetAdminProbeWithInjectedSteps drives the probe end to end, including the
// canceled context.
func TestNetAdminProbeWithInjectedSteps(t *testing.T) {
	t.Run("the capability is held", func(t *testing.T) {
		probe := netAdminProbe(netAdminSteps{
			privileged: func(string) error { return unix.EOPNOTSUPP },
			witness:    func(string) error { return unix.EOPNOTSUPP },
		})
		if err := probe(context.Background()); err != nil {
			t.Fatalf("probe: %v", err)
		}
	})

	t.Run("the probe addresses loopback, which always exists", func(t *testing.T) {
		var seen string
		probe := netAdminProbe(netAdminSteps{
			privileged: func(ifname string) error { seen = ifname; return unix.EOPNOTSUPP },
			witness:    func(string) error { return unix.EOPNOTSUPP },
		})
		_ = probe(context.Background())
		if seen != "lo" {
			t.Errorf("the probe addressed %q; anything but lo can answer ENODEV and teach the guard nothing", seen)
		}
	})

	t.Run("the context is already canceled", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		probe := netAdminProbe(netAdminSteps{
			privileged: func(string) error { t.Fatal("the probe ran with a canceled context"); return nil },
		})
		if err := probe(ctx); !errors.Is(err, context.Canceled) {
			t.Fatalf("probe = %v, want it to carry context.Canceled", err)
		}
	})
}

// TestClassifyDRBDControl keeps a missing kernel module from being reported as
// anything a container flag could fix.
func TestClassifyDRBDControl(t *testing.T) {
	cases := map[string]struct {
		err      error
		wantPass bool
		want     Cause
	}{
		"the family resolves":               {nil, true, ""},
		"the module is not loaded":          {unix.ENOENT, false, CauseKernelUnsupported},
		"netlink itself is filtered":        {unix.EPERM, false, CauseSyscallBlocked},
		"netlink is denied":                 {unix.EACCES, false, CauseSyscallBlocked},
		"the address family is unsupported": {newGenlSocketError(unix.EAFNOSUPPORT), false, CauseIndeterminate},
		"the protocol is unsupported":       {newGenlSocketError(unix.EPROTONOSUPPORT), false, CauseIndeterminate},
		"the socket is filtered":            {newGenlSocketError(unix.EPERM), false, CauseSyscallBlocked},
		"the socket is denied":              {newGenlSocketError(unix.EACCES), false, CauseSyscallBlocked},
		"no descriptor for the socket":      {newGenlSocketError(unix.EMFILE), false, CauseIndeterminate},
		"EAFNOSUPPORT from a later step":    {unix.EAFNOSUPPORT, false, CauseIndeterminate},
		"EPROTONOSUPPORT from a later step": {unix.EPROTONOSUPPORT, false, CauseIndeterminate},
		"an errno with no row":              {unix.EIO, false, CauseIndeterminate},
		"a reply too short to interpret":    {errShortNetlinkReply, false, CauseIndeterminate},
	}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			got := classifyDRBDControl(tc.err)
			if tc.wantPass {
				if got != nil {
					t.Fatalf("classifyDRBDControl(nil) = %v, want a pass", got)
				}
				return
			}
			if got == nil {
				t.Fatalf("classifyDRBDControl(%v) reported a pass", tc.err)
			}
			if got.Cause != tc.want {
				t.Errorf("Cause = %q, want %q", got.Cause, tc.want)
			}
		})
	}
}

// TestDRBDControlRemedyDoesNotSendAnOperatorAfterPrivileges is the whole reason
// this is a separate capability: a module that is not loaded cannot be loaded
// by any container configuration, and saying otherwise wastes the outage.
func TestDRBDControlRemedyDoesNotSendAnOperatorAfterPrivileges(t *testing.T) {
	remedy := classifyDRBDControl(unix.ENOENT).Remedy()

	if !strings.Contains(remedy, "modprobe drbd") {
		t.Errorf("the remedy does not name the fix:\n%s", remedy)
	}
	if !strings.Contains(remedy, "CANNOT load a module") {
		t.Errorf("the remedy does not say a container cannot fix this itself:\n%s", remedy)
	}
	if strings.Contains(remedy, "--cap-add NET_ADMIN") {
		t.Errorf("an unloaded module was answered with a capability grant:\n%s", remedy)
	}
}

// TestDRBDRemedyCoversAKernelWithoutGenericNetlink: a refused socket never gets the module's remedy.
func TestDRBDRemedyCoversAKernelWithoutGenericNetlink(t *testing.T) {
	notModule := append([]string{"modprobe"}, drbdRemedyModule...)
	checkDRBDRemedies(t, map[string]drbdRemedyCase{
		"the address family is missing": {newGenlSocketError(unix.EAFNOSUPPORT), CauseIndeterminate, drbdRemedySocket, notModule},
		"the protocol is missing":       {newGenlSocketError(unix.EPROTONOSUPPORT), CauseIndeterminate, drbdRemedySocket, notModule},
		"a wrapped errno of the socket": {newGenlSocketError(os.NewSyscallError("socket", unix.EAFNOSUPPORT)), CauseIndeterminate, drbdRemedySocket, notModule},
		"a wrapped error of the socket": {errors.Join(errors.New("the lookup failed"), newGenlSocketError(unix.EAFNOSUPPORT)), CauseIndeterminate, drbdRemedySocket, notModule},
	})
}

// TestALaterStepIsNoRefusedSocket: the errnos of a refused socket, answered by the send, the receive or
// the kernel's reply, say nothing about the socket and nothing about the drbd module.
func TestALaterStepIsNoRefusedSocket(t *testing.T) {
	for name, err := range map[string]error{
		"the address family":  unix.EAFNOSUPPORT,
		"the protocol":        unix.EPROTONOSUPPORT,
		"a wrapped send step": os.NewSyscallError("sendto", unix.EAFNOSUPPORT),
	} {
		t.Run(name, func(t *testing.T) {
			remedy := classifyDRBDControl(err).Remedy()
			for _, not := range append(append([]string{"modprobe"}, drbdRemedyModule...), drbdRemedySocket...) {
				if strings.Contains(remedy, not) {
					t.Errorf("the remedy says %q, which this step does not establish:\n%s", not, remedy)
				}
			}
			if remedy != causeRemedies[CauseIndeterminate] {
				t.Errorf("the remedy is not the one for an undetermined answer:\n%s", remedy)
			}
		})
	}
}

// TestTheSocketErrorKeepsItsErrno: a caller matches the errno through every layer of the finding.
func TestTheSocketErrorKeepsItsErrno(t *testing.T) {
	refused := newGenlSocketError(unix.EPROTONOSUPPORT)
	for name, err := range map[string]error{
		"bare":       refused,
		"wrapped":    errors.Join(errors.New("the lookup failed"), refused),
		"classified": classifyDRBDControl(refused),
	} {
		if !errors.Is(err, unix.EPROTONOSUPPORT) {
			t.Errorf("%s: errors.Is does not find the errno in %v", name, err)
		}
		if errors.Is(err, unix.EAFNOSUPPORT) {
			t.Errorf("%s: errors.Is finds an errno that is not in %v", name, err)
		}
	}
}

// TestAnAmbiguousSocketErrnoEstablishesNoCause: a policy gives the same errnos as a kernel without generic
// netlink, so a caller must not be told that no configuration can help.
func TestAnAmbiguousSocketErrnoEstablishesNoCause(t *testing.T) {
	for _, errno := range []unix.Errno{unix.EAFNOSUPPORT, unix.EPROTONOSUPPORT} {
		t.Run(errno.Error(), func(t *testing.T) {
			checkAmbiguousSocket(t, classifyDRBDControl(newGenlSocketError(errno)), errno)
		})
	}
}

// checkAmbiguousSocket: the finding claims no cause, and keeps the errno and the remedy of a refused socket.
func checkAmbiguousSocket(t *testing.T, err error, errno unix.Errno) {
	t.Helper()
	if errors.Is(err, ErrKernelUnsupported) {
		t.Errorf("the finding matches ErrKernelUnsupported, which the errno does not establish: %v", err)
	}
	for _, want := range []error{ErrUnavailable, ErrIndeterminate, errno} {
		if !errors.Is(err, want) {
			t.Errorf("the finding does not match %q: %v", want, err)
		}
	}
	var finding *CapabilityError
	if !errors.As(err, &finding) {
		t.Fatalf("the lookup = %v, want a *CapabilityError", err)
	}
	if remedy := finding.Remedy(); remedy != genericNetlinkRemedy {
		t.Errorf("the finding got another remedy than that of a refused socket:\n%s", remedy)
	}
}

// TestAnyOtherSocketErrnoKeepsTheRemedyOfItsCause: only the ambiguous errnos get the text about both.
func TestAnyOtherSocketErrnoKeepsTheRemedyOfItsCause(t *testing.T) {
	blocked := remedies[remedyKey{CapabilityDRBDControl, CauseSyscallBlocked}]
	for errno, want := range map[unix.Errno]string{
		unix.EPERM:  blocked,
		unix.EACCES: blocked,
		unix.EMFILE: causeRemedies[CauseIndeterminate],
		unix.ENOMEM: causeRemedies[CauseIndeterminate],
	} {
		if remedy := classifyDRBDControl(newGenlSocketError(errno)).Remedy(); remedy != want {
			t.Errorf("%v from the socket got another remedy than that of its cause:\n%s", errno, remedy)
		}
	}
}

// TestALookupUnderAnAddressFamilyPolicy drives the live lookup while a seccomp filter refuses the socket
// call, as an address-family policy does. The kernel here supports generic netlink.
func TestALookupUnderAnAddressFamilyPolicy(t *testing.T) {
	for _, errno := range []unix.Errno{unix.EAFNOSUPPORT, unix.EPROTONOSUPPORT} {
		t.Run(errno.Error(), func(t *testing.T) {
			var filterErr, err error
			done := make(chan struct{})
			go func() {
				defer close(done)
				// Never unlocked: the filter cannot be removed, so its thread ends with the goroutine.
				runtime.LockOSThread()
				if filterErr = refuseSockets(errno); filterErr == nil {
					err = drbdControlProbe(liveDRBDControlSteps())(context.Background())
				}
			}()
			<-done
			if filterErr != nil {
				t.Fatalf("installing the filter: %v", filterErr)
			}
			checkAmbiguousSocket(t, err, errno)
		})
	}
}

// refuseSockets makes every later socket call of this thread fail with errno.
func refuseSockets(errno unix.Errno) error {
	filter := []unix.SockFilter{
		// The syscall number is the first word of struct seccomp_data.
		{Code: unix.BPF_LD | unix.BPF_W | unix.BPF_ABS, K: 0},
		{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, Jf: 1, K: unix.SYS_SOCKET},
		{Code: unix.BPF_RET | unix.BPF_K, K: unix.SECCOMP_RET_ERRNO | uint32(errno)},
		{Code: unix.BPF_RET | unix.BPF_K, K: unix.SECCOMP_RET_ALLOW},
	}
	program := unix.SockFprog{Len: uint16(len(filter)), Filter: &filter[0]}
	if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
		return err
	}
	return unix.Prctl(unix.PR_SET_SECCOMP, unix.SECCOMP_MODE_FILTER, uintptr(unsafe.Pointer(&program)), 0, 0)
}

// TestOnlyAFailedSocketIsASocketError drives the live lookup. With no descriptor left the socket
// cannot be opened; an over-long name fails after it.
func TestOnlyAFailedSocketIsASocketError(t *testing.T) {
	var limit unix.Rlimit
	if err := unix.Getrlimit(unix.RLIMIT_NOFILE, &limit); err != nil {
		t.Fatalf("reading the descriptor limit: %v", err)
	}
	if err := unix.Setrlimit(unix.RLIMIT_NOFILE, &unix.Rlimit{Cur: 0, Max: limit.Max}); err != nil {
		t.Fatalf("lowering the descriptor limit: %v", err)
	}
	refused := resolveGenlFamily("nlctrl")
	if err := unix.Setrlimit(unix.RLIMIT_NOFILE, &limit); err != nil {
		t.Fatalf("restoring the descriptor limit: %v", err)
	}
	var socketErr *genlSocketError
	var errno unix.Errno
	if !errors.As(refused, &socketErr) || !errors.As(refused, &errno) {
		t.Errorf("a lookup without a socket = %v, want a *genlSocketError with the errno", refused)
	}

	later := resolveGenlFamily(strings.Repeat("x", genlNameSize))
	if later == nil {
		t.Fatal("resolving an over-long name passed")
	}
	// Where a policy refuses the socket itself, the lookup never gets to the name.
	if errors.Is(later, unix.EINVAL) && errors.As(later, &socketErr) {
		t.Errorf("a failure after the socket = %v, which is reported as the socket's", later)
	}
}

// TestASocketErrnoChangesOnlyTheDRBDRemedy: a refused socket picks the text for the family lookup alone.
func TestASocketErrnoChangesOnlyTheDRBDRemedy(t *testing.T) {
	for key, want := range map[remedyKey]string{
		{CapabilityDeviceMapper, CauseKernelUnsupported}: remedies[remedyKey{CapabilityDeviceMapper, CauseKernelUnsupported}],
		{CapabilityDeviceMapper, CauseIndeterminate}:     causeRemedies[CauseIndeterminate],
		{CapabilityDRBDControl, CauseSyscallBlocked}:     remedies[remedyKey{CapabilityDRBDControl, CauseSyscallBlocked}],
	} {
		remedy := (&CapabilityError{Capability: key.capability, Cause: key.cause, Err: newGenlSocketError(unix.EAFNOSUPPORT)}).Remedy()
		if remedy != want {
			t.Errorf("%s/%s with a socket error got another remedy:\n%s", key.capability, key.cause, remedy)
		}
	}
}

// TestTheSocketRemedyDoesNotRecommendPrivileged: the remedy a refused socket selects is in no table.
func TestTheSocketRemedyDoesNotRecommendPrivileged(t *testing.T) {
	for _, errno := range []error{unix.EAFNOSUPPORT, unix.EPROTONOSUPPORT} {
		t.Run("drbd without generic netlink/"+errno.Error(), func(t *testing.T) {
			checkPrivilegedAdvice(t, "the remedy", (&CapabilityError{Capability: CapabilityDRBDControl, Cause: CauseIndeterminate, Err: newGenlSocketError(errno)}).Remedy())
		})
	}
}

// TestDRBDControlProbeWithInjectedSteps drives the probe and its cancellation.
func TestDRBDControlProbeWithInjectedSteps(t *testing.T) {
	t.Run("the family resolves", func(t *testing.T) {
		var asked string
		probe := drbdControlProbe(drbdControlSteps{family: func(n string) error { asked = n; return nil }})
		if err := probe(context.Background()); err != nil {
			t.Fatalf("probe: %v", err)
		}
		if asked != "drbd" {
			t.Errorf("the probe resolved %q, want the drbd family", asked)
		}
	})

	t.Run("the module is absent", func(t *testing.T) {
		probe := drbdControlProbe(drbdControlSteps{family: func(string) error { return unix.ENOENT }})
		if err := probe(context.Background()); !errors.Is(err, ErrKernelUnsupported) {
			t.Fatalf("probe = %v, want ErrKernelUnsupported", err)
		}
	})

	t.Run("the context is already canceled", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		probe := drbdControlProbe(drbdControlSteps{
			family: func(string) error { t.Fatal("the probe ran with a canceled context"); return nil },
		})
		if err := probe(ctx); !errors.Is(err, context.Canceled) {
			t.Fatalf("probe = %v, want it to carry context.Canceled", err)
		}
	})
}

// TestLiveGenlFamilyResolutionCanSayYes is the positive control this package
// insists on everywhere else: before trusting that "drbd is absent" means the
// module is not loaded, prove the query can report a family that IS present.
//
// nlctrl is the generic-netlink control family itself. It is registered on every
// kernel with CONFIG_GENERIC_NETLINK, so a resolver that cannot find it is
// broken rather than reporting an absent module — and without this assertion,
// a resolver that returned ENOENT for everything would look exactly like a
// correct one on a host with no DRBD.
func TestLiveGenlFamilyResolutionCanSayYes(t *testing.T) {
	checkGenlFamilyResolution(t)
}

// checkGenlFamilyResolution holds the live lookup to what this thread's environment allows.
func checkGenlFamilyResolution(t *testing.T) {
	// Short enough to be a legal family name: the kernel's GENL_NAMSIZ is 16,
	// and an over-long name answers EINVAL, which would prove nothing about
	// whether the family exists. Measured while writing this.
	const absent = "nosuchfam"

	control := resolveGenlFamily("nlctrl")

	// Where netlink itself is refused — a seccomp profile with no AF_NETLINK
	// socket, which is a real deployment and was reproduced in review — the
	// resolver cannot say yes about ANYTHING, and this test asserts the
	// property that actually matters there instead.
	//
	// It is NOT skipped. A skip would report success for an environment in
	// which the interesting question is live: does a BLOCKED netlink get
	// reported as a blocked syscall, or misreported as an absent module? The
	// second would send an operator to modprobe something already loaded, so it
	// is worth more than the positive control here.
	//
	// An unsupported address family or protocol comes from a policy as well as
	// from the kernel, so there the probe must name neither.
	if want, refused := refusedLookupCause(control); refused {
		got := resolveGenlFamily(absent)
		if errors.Is(got, unix.ENOENT) {
			t.Fatalf("netlink is refused (%v) and an absent family still reported ENOENT; a refused path must never look like an unloaded module", control)
		}
		for name, err := range map[string]error{"nlctrl": control, absent: got} {
			finding := classifyDRBDControl(err)
			if finding == nil {
				t.Fatalf("netlink is refused (%v) and looking up %s passed", control, name)
			}
			if finding.Cause != want {
				t.Errorf("netlink is refused (%v) and the cause for %s is %q, want %q — an operator must not be sent to modprobe a module that is already there",
					control, name, finding.Cause, want)
			}
		}
		return
	}

	// Netlink is reachable, so the positive control applies: nlctrl is the
	// generic-netlink control family itself, registered on every kernel with
	// CONFIG_GENERIC_NETLINK. A resolver that cannot find it is broken rather
	// than reporting an absent module — and without this, a resolver that
	// returned ENOENT for everything would look exactly like a correct one on a
	// host with no DRBD.
	if control != nil {
		t.Fatalf("resolving nlctrl, which every kernel registers: %v — the resolver cannot say yes, so its noes mean nothing", control)
	}

	if err := resolveGenlFamily(absent); !errors.Is(err, unix.ENOENT) {
		t.Fatalf("resolving a family that cannot exist = %v, want ENOENT", err)
	}
}

// refusedLookupCause returns the cause the probe owes a lookup that a healthy host can refuse. The two ambiguous
// errnos count from the socket call alone: a later step has no reason to give them.
func refusedLookupCause(err error) (Cause, bool) {
	if errors.Is(err, unix.EPERM) || errors.Is(err, unix.EACCES) {
		return CauseSyscallBlocked, true
	}
	var refused *genlSocketError
	if errors.As(err, &refused) && (errors.Is(err, unix.EAFNOSUPPORT) || errors.Is(err, unix.EPROTONOSUPPORT)) {
		return CauseIndeterminate, true
	}
	return "", false
}

// TestOnlyAKnownRefusalExcusesTheLookup: any other failure of the live lookup still fails its test.
func TestOnlyAKnownRefusalExcusesTheLookup(t *testing.T) {
	for name, tc := range map[string]struct {
		err  error
		want Cause
	}{
		"the socket is filtered":              {newGenlSocketError(unix.EPERM), CauseSyscallBlocked},
		"the socket is denied":                {newGenlSocketError(unix.EACCES), CauseSyscallBlocked},
		"the send is denied":                  {unix.EACCES, CauseSyscallBlocked},
		"the address family is unsupported":   {newGenlSocketError(unix.EAFNOSUPPORT), CauseIndeterminate},
		"the protocol is unsupported":         {newGenlSocketError(unix.EPROTONOSUPPORT), CauseIndeterminate},
		"no failure":                          {nil, ""},
		"no such family":                      {unix.ENOENT, ""},
		"no descriptor left":                  {newGenlSocketError(unix.EMFILE), ""},
		"EAFNOSUPPORT from a later step":      {unix.EAFNOSUPPORT, ""},
		"EPROTONOSUPPORT from a later step":   {unix.EPROTONOSUPPORT, ""},
		"a reply that is too short to be one": {errShortNetlinkReply, ""},
	} {
		t.Run(name, func(t *testing.T) {
			if got, refused := refusedLookupCause(tc.err); got != tc.want || refused != (tc.want != "") {
				t.Errorf("refusedLookupCause(%v) = %q, %v; want %q", tc.err, got, refused, tc.want)
			}
		})
	}
}

// TestLiveNetAdminProbeAgreesWithTheEnvironment is the two-sided check on a real
// kernel, against an independent reading of the capability bit.
func TestLiveNetAdminProbeAgreesWithTheEnvironment(t *testing.T) {
	checkNetAdminProbe(t)
}

// checkNetAdminProbe holds the live probe to what this thread's environment allows.
func checkNetAdminProbe(t *testing.T) {
	err := netAdminProbe(liveNetAdminSteps())(context.Background())

	// Without a socket the ioctl is never issued, so the capability decides nothing.
	if socketErr := openInetSocket(); socketErr != nil {
		if want, refused := refusedInetSocketFinding(socketErr); refused {
			requireClassified(t, err)
			if !errors.Is(err, want) {
				t.Errorf("the socket is refused (%v) and the probe said %v, want %v", socketErr, err, want)
			}
			return
		}
	}

	if hasCapability(t, capNetAdmin) {
		if err != nil {
			t.Fatalf("CAP_NET_ADMIN is held and the probe refused: %v", err)
		}
		return
	}
	if err == nil {
		t.Fatal("CAP_NET_ADMIN is absent and the probe passed")
	}
	requireClassified(t, err)
	if !errors.Is(err, ErrPrivilegeMissing) && !errors.Is(err, ErrSyscallBlocked) && !errors.Is(err, ErrPrivilegeOrPolicy) {
		t.Errorf("the probe said %v; with the capability absent the refusal must name the capability or the filter", err)
	}
}

// openInetSocket opens the kind of socket the ethtool ioctl needs, and closes it.
func openInetSocket() error {
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return err
	}
	return unix.Close(fd)
}

// refusedInetSocketFinding returns what the net-admin probe owes a refused socket. EPERM and EACCES are the refusals
// of a policy; the others name no mechanism.
func refusedInetSocketFinding(err error) (error, bool) {
	switch {
	case errors.Is(err, unix.EPERM), errors.Is(err, unix.EACCES):
		return ErrSyscallBlocked, true
	case errors.Is(err, unix.EAFNOSUPPORT), errors.Is(err, unix.EPROTONOSUPPORT):
		return ErrIndeterminate, true
	}
	return nil, false
}

// TestOnlyAKnownRefusalExcusesTheNetAdminProbe: any other failure of the socket still fails the live test.
func TestOnlyAKnownRefusalExcusesTheNetAdminProbe(t *testing.T) {
	for errno, want := range map[unix.Errno]error{
		unix.EPERM:           ErrSyscallBlocked,
		unix.EACCES:          ErrSyscallBlocked,
		unix.EAFNOSUPPORT:    ErrIndeterminate,
		unix.EPROTONOSUPPORT: ErrIndeterminate,
		unix.EMFILE:          nil,
		unix.ENOMEM:          nil,
	} {
		if got, refused := refusedInetSocketFinding(errno); !errors.Is(got, want) || refused != (want != nil) {
			t.Errorf("refusedInetSocketFinding(%v) = %v, %v; want %v", errno, got, refused, want)
		}
	}
}

// capNetAdmin is bit 12 of the capability bitmask.
const capNetAdmin = 12

// hasCapability reads the effective capability set as an INDEPENDENT oracle.
// The guard itself must never do this — that is the whole doctrine — but a test
// checking the guard should, because it is a second unrelated source of truth
// for the same fact.
func hasCapability(t *testing.T, bit uint) bool {
	t.Helper()
	status, err := os.ReadFile("/proc/self/status")
	if err != nil {
		t.Fatalf("reading /proc/self/status, which this test needs as its oracle: %v", err)
	}
	for _, line := range strings.Split(string(status), "\n") {
		if !strings.HasPrefix(line, "CapEff:") {
			continue
		}
		effective, err := strconv.ParseUint(strings.TrimSpace(strings.TrimPrefix(line, "CapEff:")), 16, 64)
		if err != nil {
			t.Fatalf("parsing CapEff: %v", err)
		}
		return effective&(1<<bit) != 0
	}
	t.Fatal("/proc/self/status carried no CapEff line")
	return false
}

// TestTheLiveChecksAcceptARefusedSocket runs the live checks where a policy refuses every socket call.
func TestTheLiveChecksAcceptARefusedSocket(t *testing.T) {
	for name, check := range map[string]func(*testing.T){
		"the generic-netlink lookup": checkGenlFamilyResolution,
		"the net-admin probe":        checkNetAdminProbe,
	} {
		for _, errno := range []unix.Errno{unix.EPERM, unix.EACCES, unix.EAFNOSUPPORT, unix.EPROTONOSUPPORT} {
			t.Run(name+"/"+unix.ErrnoName(errno), func(t *testing.T) {
				// Never unlocked: the filter cannot be removed, so its thread ends with the subtest.
				runtime.LockOSThread()
				if err := refuseSockets(errno); err != nil {
					t.Fatalf("installing the filter: %v", err)
				}
				check(t)
			})
		}
	}
}

// TestAnEthtoolSocketThatCannotBeOpenedIsReportedAsSuch drives the live steps while a filter answers the
// socket call. No ioctl is issued then, so neither the driver nor the capability has said anything.
func TestAnEthtoolSocketThatCannotBeOpenedIsReportedAsSuch(t *testing.T) {
	live := liveNetAdminSteps()
	for read, steps := range map[string]netAdminSteps{
		"the first read":  live,
		"the second read": {privileged: func(string) error { return unix.EPERM }, witness: live.witness},
	} {
		for errno, want := range map[unix.Errno]struct {
			cause  Cause
			remedy []string
		}{
			unix.EPERM:           {CauseSyscallBlocked, []string{"Allow socket (AF_INET)", "seccomp"}},
			unix.EACCES:          {CauseSyscallBlocked, []string{"Allow socket (AF_INET)", "seccomp"}},
			unix.EAFNOSUPPORT:    {CauseIndeterminate, []string{"AF_INET in RestrictAddressFamilies=", "on a kernel with"}},
			unix.EPROTONOSUPPORT: {CauseIndeterminate, []string{"AF_INET in RestrictAddressFamilies=", "on a kernel with"}},
			unix.EMFILE:          {CauseIndeterminate, []string{causeRemedies[CauseIndeterminate]}},
			// From the ioctl this one means that the driver was reached.
			unix.EOPNOTSUPP: {CauseIndeterminate, []string{causeRemedies[CauseIndeterminate]}},
		} {
			t.Run(read+"/"+unix.ErrnoName(errno), func(t *testing.T) {
				// Never unlocked: the filter cannot be removed, so its thread ends with the subtest.
				runtime.LockOSThread()
				if err := refuseSockets(errno); err != nil {
					t.Fatalf("installing the filter: %v", err)
				}
				err := netAdminProbe(steps)(context.Background())

				var finding *CapabilityError
				if !errors.As(err, &finding) {
					t.Fatalf("the probe = %v, want a *CapabilityError", err)
				}
				if finding.Cause != want.cause {
					t.Errorf("Cause = %q, want %q", finding.Cause, want.cause)
				}
				if !errors.Is(err, errno) {
					t.Errorf("the finding lost the errno of the socket: %v", err)
				}
				if !strings.Contains(err.Error(), "opening the ethtool socket: "+errno.Error()) {
					t.Errorf("the finding does not say that the socket failed: %v", err)
				}
				if strings.Contains(err.Error(), "\n") {
					t.Errorf("the finding is not one line: %q", err)
				}
				for _, wrong := range []string{"points to a filter on the ioctl", "reached the driver", "did not reach the driver"} {
					if strings.Contains(finding.Probe, wrong) {
						t.Errorf("the finding says %q, which no ioctl has shown: %q", wrong, finding.Probe)
					}
				}
				remedy := finding.Remedy()
				if strings.Contains(remedy, "NET_ADMIN") {
					t.Errorf("the remedy names the capability:\n%s", remedy)
				}
				for _, text := range want.remedy {
					if !strings.Contains(remedy, text) {
						t.Errorf("the remedy does not say %q:\n%s", text, remedy)
					}
				}
				checkPrivilegedAdvice(t, "the remedy", remedy)
			})
		}
	}
}

// TestAnEthtoolIoctlErrnoKeepsItsMeaning: the errnos that a socket can give as well are read as before when
// the ioctl gives them.
func TestAnEthtoolIoctlErrnoKeepsItsMeaning(t *testing.T) {
	for name, tc := range map[string]struct {
		privileged, witness error
		want                Cause
	}{
		"the first read, EPERM":         {unix.EPERM, unix.EOPNOTSUPP, CausePrivilegeMissing},
		"the first read, EACCES":        {unix.EACCES, unix.EOPNOTSUPP, CauseIndeterminate},
		"the first read, EAFNOSUPPORT":  {unix.EAFNOSUPPORT, unix.EOPNOTSUPP, CauseIndeterminate},
		"the first read, EMFILE":        {unix.EMFILE, unix.EOPNOTSUPP, CauseIndeterminate},
		"the second read, EPERM":        {unix.EPERM, unix.EPERM, CauseSyscallBlocked},
		"the second read, EACCES":       {unix.EPERM, unix.EACCES, CauseSyscallBlocked},
		"the second read, EAFNOSUPPORT": {unix.EPERM, unix.EAFNOSUPPORT, CauseIndeterminate},
		"the second read, EMFILE":       {unix.EPERM, unix.EMFILE, CauseIndeterminate},
	} {
		t.Run(name, func(t *testing.T) {
			got := classifyNetAdmin(tc.privileged, func() error { return tc.witness })
			if got == nil {
				t.Fatal("classifyNetAdmin reported a pass")
			}
			if got.Cause != tc.want {
				t.Errorf("Cause = %q, want %q", got.Cause, tc.want)
			}
			want, ok := remedies[remedyKey{CapabilityNetAdmin, tc.want}]
			if !ok {
				want = causeRemedies[tc.want]
			}
			if got.Remedy() != want {
				t.Errorf("the finding got another remedy than that of its cause:\n%s", got.Remedy())
			}
			if strings.Contains(got.Error(), "opening the ethtool socket") {
				t.Errorf("the finding blames the socket: %v", got)
			}
		})
	}
}

// TestOnlyAFailedSocketIsAnEthtoolSocketError drives the ioctls against an interface that does not exist: they
// fail behind the socket, and the errno is the ioctl's own.
func TestOnlyAFailedSocketIsAnEthtoolSocketError(t *testing.T) {
	socketErr := openInetSocket()
	steps := liveNetAdminSteps()
	for name, read := range map[string]func(string) error{"the first read": steps.privileged, "the second read": steps.witness} {
		err := read("absent0")
		if err == nil {
			t.Errorf("%s of an absent interface passed", name)
		}
		var unopened *ethtoolSocketError
		if isSocket := errors.As(err, &unopened); isSocket != (socketErr != nil) {
			t.Errorf("%s = %v, which is reported as the socket's = %v; the socket itself gives %v", name, err, isSocket, socketErr)
		}
	}
}
