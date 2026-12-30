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

package local

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/jeremyhahn/go-blockstore/internal/mountinfo"
	"github.com/jeremyhahn/go-blockstore/pkg/common"
)

const (
	dataDevice  = "/dev/vg0/data"
	dataMapping = "/dev/mapper/bs-vg0_data"
)

// silenceProbes makes the nth blkid calls for device (1-based) answer as for a node that is not there yet.
func (f *fakeRunner) silenceProbes(device string, nth ...int) *fakeRunner {
	f.mu.Lock()
	answer := f.handlers["blkid"]
	f.mu.Unlock()

	var probes int
	return f.on("blkid", func(args []string, stdin []byte) ([]byte, error) {
		if args[len(args)-1] == device {
			f.mu.Lock()
			probes++
			silent := slices.Contains(nth, probes)
			f.mu.Unlock()
			if silent {
				return nil, &ExitError{Name: "blkid", Args: args, Code: blkidNoSignature}
			}
		}
		return answer(args, stdin)
	})
}

// probesOf counts the blkid calls for device.
func (f *fakeRunner) probesOf(device string) int {
	var n int
	for _, line := range f.lines() {
		if line == "blkid -p -o export "+device {
			n++
		}
	}
	return n
}

// luksVolume is a tagged LUKS volume with ext4 inside, whose nth probes are silent.
func luksVolume(active bool, nth ...int) *fakeRunner {
	return newFakeRunner().
		withLVs(lvFixture{
			Name: "data", SizeBytes: gib + luksHeaderBytes, Active: active,
			Tags: []string{encryptedTagFor(luksHeaderBytes)},
		}).
		withBlkid(map[string]string{dataDevice: fsTypeLUKS, dataMapping: "ext4"}).
		silenceProbes(dataDevice, nth...)
}

// extAndJFS is what wipefs lists for a device with both signatures, where blkid is silent.
const extAndJFS = "data  0x438   ext2 0b51a4a6-3f1c-4a1e-9a5e-6f4c2f0d1b11\ndata  0x8000  jfs  7d8f7a0e-52f7-4a0b-8a4e-2d3b8a0c6e55"

// withSignatures makes wipefs list these for device, and nothing for any other.
func (f *fakeRunner) withSignatures(device, listed string) *fakeRunner {
	return f.on("wipefs", func(args []string, _ []byte) ([]byte, error) {
		if args[len(args)-1] == device {
			return []byte(listed), nil
		}
		return nil, nil
	})
}

// assertTagKept fails when the header tag was written or removed.
func assertTagKept(t *testing.T, runner *fakeRunner) {
	t.Helper()
	for _, line := range runner.lines() {
		if strings.Contains(line, "--deltag blockstore.luks-header") || strings.Contains(line, "--addtag blockstore.luks-header") {
			t.Errorf("the header tag of a valid container was changed: %q", line)
		}
	}
}

func TestAttachUnlocksAContainerWhoseFirstProbeWasSilent(t *testing.T) {
	runner := luksVolume(false, 1)
	p := newTestProvider(t, runner, withKey)

	info, err := p.Attach(context.Background(), "data", "node-a")
	if err != nil {
		t.Fatalf("Attach: %v", err)
	}
	if info.DevicePath != dataMapping {
		t.Errorf("DevicePath = %q, want the mapping %q", info.DevicePath, dataMapping)
	}
	assertLine(t, runner, "luks open "+dataDevice+" bs-vg0_data")
	assertTagKept(t, runner)
}

func TestDetachLocksAContainerWhoseFirstProbeWasSilent(t *testing.T) {
	runner := luksVolume(true, 1).withOpenMappings("bs-vg0_data")
	p := newTestProvider(t, runner, withKey)

	if err := p.Detach(context.Background(), "data", "node-a"); err != nil {
		t.Fatalf("Detach: %v", err)
	}
	assertLine(t, runner, "luks close bs-vg0_data")
	assertTagKept(t, runner)
}

// TestResizeGrowsAContainerThroughASilentProbe: Resize probes the volume to size it, again to open it, and then
// the mapping.
func TestResizeGrowsAContainerThroughASilentProbe(t *testing.T) {
	for name, runner := range map[string]*fakeRunner{
		"sizing":     luksVolume(false, 1),
		"opening":    luksVolume(false, 2),
		"filesystem": luksVolume(false).silenceProbes(dataMapping, 1),
	} {
		t.Run(name, func(t *testing.T) {
			p := newTestProvider(t, runner, withKey)

			if err := p.Resize(context.Background(), "data", 2*gib); err != nil {
				t.Fatalf("Resize: %v", err)
			}
			assertLine(t, runner, "lvextend --size 2164260864b vg0/data")
			assertLine(t, runner, "resize2fs "+dataMapping)
			assertTagKept(t, runner)
		})
	}
}

// TestResizeRefusesAnUnlockedContainerThroughASilentProbe: taken for a raw volume, it would grow under its mapping.
func TestResizeRefusesAnUnlockedContainerThroughASilentProbe(t *testing.T) {
	runner := luksVolume(true, 2).withOpenMappings("bs-vg0_data")
	p := newTestProvider(t, runner, withKey)

	if err := p.Resize(context.Background(), "data", 2*gib); !errors.Is(err, ErrResizeWhileAttached) {
		t.Errorf("Resize = %v, want ErrResizeWhileAttached", err)
	}
	runner.mustNotRun(t, "lvextend")
}

func TestMountUsesTheMappingAfterASilentProbe(t *testing.T) {
	runner := luksVolume(true, 1).withOpenMappings("bs-vg0_data")
	p := newTestProvider(t, runner, withKey)

	if err := p.Mount(context.Background(), "data", "/mnt/data", common.MountOptions{FSType: "ext4"}); err != nil {
		t.Fatalf("Mount: %v", err)
	}
	if calls := runner.mountCalls(); len(calls) != 1 || calls[0].Source != dataMapping {
		t.Errorf("mounts = %+v, want one of %s", calls, dataMapping)
	}
}

func TestUnmountFindsTheMappingAfterASilentProbe(t *testing.T) {
	runner := luksVolume(true, 1).withOpenMappings("bs-vg0_data").
		withMounts(map[string][]string{dataMapping: {"/mnt/data"}})
	p := newTestProvider(t, runner, withKey)

	if err := p.Unmount(context.Background(), "data", "/mnt/data"); err != nil {
		t.Fatalf("Unmount: %v", err)
	}
	if got := runner.unmountCalls(); !slices.Equal(got, []string{"/mnt/data"}) {
		t.Errorf("unmounted %v, want /mnt/data", got)
	}
}

// TestDeleteTearsDownAContainerThroughASilentProbe: Delete probes once for the mounts and once for the mapping.
func TestDeleteTearsDownAContainerThroughASilentProbe(t *testing.T) {
	for name, nth := range map[string]int{"mounts": 1, "mapping": 2} {
		t.Run(name, func(t *testing.T) {
			runner := luksVolume(true, nth).withOpenMappings("bs-vg0_data").
				withMounts(map[string][]string{dataMapping: {"/mnt/data"}})
			p := newTestProvider(t, runner, withKey)

			if err := p.Delete(context.Background(), "data"); err != nil {
				t.Fatalf("Delete: %v", err)
			}
			if got := runner.unmountCalls(); !slices.Equal(got, []string{"/mnt/data"}) {
				t.Errorf("unmounted %v, want /mnt/data", got)
			}
			assertLine(t, runner, "luks close bs-vg0_data")
		})
	}
}

// TestStatusSizesAContainerWhoseFirstProbeWasSilent: without a tag nothing else tells it from a raw volume.
func TestStatusSizesAContainerWhoseFirstProbeWasSilent(t *testing.T) {
	runner := luksVolume(true, 1).
		withLVs(lvFixture{Name: "data", SizeBytes: gib + luksHeaderBytes, Active: true})
	p := newTestProvider(t, runner)

	status, err := p.Status(context.Background(), "data")
	if err != nil {
		t.Fatalf("Status: %v", err)
	}
	if status.State != common.VolumeStateAvailable || status.SizeBytes != gib {
		t.Errorf("Status = %s with %d bytes, want %s with %d", status.State, status.SizeBytes, common.VolumeStateAvailable, gib)
	}
}

// TestStatusOfAVolumeDeletedUnderneathIsNotFound: its node goes with it, and the volume is what was asked about.
func TestStatusOfAVolumeDeletedUnderneathIsNotFound(t *testing.T) {
	for name, tags := range map[string][]string{"tagged": {encryptedTagFor(luksHeaderBytes)}, "untagged": nil} {
		t.Run(name, func(t *testing.T) {
			runner := newFakeRunner().
				withLVsThen([]lvFixture{{Name: "data", SizeBytes: gib, Active: true, Tags: tags}}, nil).
				failMountTable(&mountinfo.DeviceError{Path: dataDevice, Err: os.ErrNotExist})
			p := newTestProvider(t, runner)

			if _, err := p.Status(context.Background(), "data"); !errors.Is(err, common.ErrNotFound) {
				t.Errorf("Status = %v, want ErrNotFound", err)
			}
		})
	}
}

// statusSteps are the lookups of Status that fail when the volume is detached after it was listed as active.
var statusSteps = map[string]struct {
	script func(*fakeRunner)
	cause  func(error) bool
}{
	"device": {
		script: func(r *fakeRunner) {
			r.failMountTable(&mountinfo.DeviceError{Path: dataDevice, Err: os.ErrNotExist})
		},
		cause: func(err error) bool { return errors.Is(err, os.ErrNotExist) },
	},
	"signatures": {
		script: func(r *fakeRunner) { r.fail("wipefs", 1, "No such file or directory") },
		cause:  func(err error) bool { exit, ok := asExitError(err); return ok && exit.Name == "wipefs" },
	},
	"header": {
		script: func(r *fakeRunner) {
			r.withBlkid(map[string]string{dataDevice: fsTypeLUKS}).withOpenMappings("bs-vg0_data").withLUKSDumpFailure(dataDevice)
		},
		cause: func(err error) bool { return strings.Contains(err.Error(), "LUKS header") },
	},
	"tag": {
		script: func(r *fakeRunner) { r.withBlkid(map[string]string{dataDevice: "ext4"}) },
		cause:  func(err error) bool { var header *HeaderError; return errors.As(err, &header) },
	},
	"mounts": {
		script: func(r *fakeRunner) {
			r.withBlkid(map[string]string{dataDevice: fsTypeLUKS}).withOpenMappings("bs-vg0_data").
				failMountTableAfter(1, &mountinfo.DeviceError{Path: dataMapping, Err: os.ErrNotExist})
		},
		cause: func(err error) bool { return errors.Is(err, os.ErrNotExist) },
	},
}

// TestStatusOfAVolumeThatMovesDuringTheCall: whichever lookup notices it, the answer is that of the volume as it is now.
func TestStatusOfAVolumeThatMovesDuringTheCall(t *testing.T) {
	volume := func(active bool) []lvFixture {
		return []lvFixture{{Name: "data", SizeBytes: gib, Active: active, Tags: []string{encryptedTagFor(luksHeaderBytes)}}}
	}
	for step, tc := range statusSteps {
		status := func(t *testing.T, then []lvFixture) (common.VolumeStatus, error) {
			t.Helper()
			runner := newFakeRunner().withLVsThen(volume(true), then)
			tc.script(runner)
			return newTestProvider(t, runner, withKey).Status(context.Background(), "data")
		}
		t.Run(step+"/inactive", func(t *testing.T) {
			got, err := status(t, volume(false))
			if err != nil {
				t.Fatalf("Status: %v", err)
			}
			want := common.VolumeStatus{ID: "data", State: common.VolumeStateAvailable, SizeBytes: gib - luksHeaderBytes}
			if !reflect.DeepEqual(got, want) {
				t.Errorf("Status = %+v, want %+v", got, want)
			}
		})
		t.Run(step+"/deleted", func(t *testing.T) {
			if _, err := status(t, nil); !errors.Is(err, common.ErrNotFound) {
				t.Errorf("Status = %v, want ErrNotFound", err)
			}
		})
		t.Run(step+"/still active", func(t *testing.T) {
			if _, err := status(t, volume(true)); err == nil || errors.Is(err, common.ErrNotFound) || !tc.cause(err) {
				t.Errorf("Status = %v, want the error of the lookup", err)
			}
		})
	}
}

// TestStatusKeepsTheCauseWhenTheSecondListingFails: neither error tells the whole story alone.
func TestStatusKeepsTheCauseWhenTheSecondListingFails(t *testing.T) {
	for step, tc := range statusSteps {
		t.Run(step, func(t *testing.T) {
			listing := lvsJSON(lvFixture{Name: "data", SizeBytes: gib, Active: true, Tags: []string{encryptedTagFor(luksHeaderBytes)}})
			errListing := errors.New("the volume group cannot be listed")
			listed := false
			runner := newFakeRunner().on("lvs", func([]string, []byte) ([]byte, error) {
				if listed {
					return nil, errListing
				}
				listed = true
				return listing, nil
			})
			tc.script(runner)

			_, err := newTestProvider(t, runner, withKey).Status(context.Background(), "data")
			if err == nil || !errors.Is(err, errListing) || !tc.cause(err) {
				t.Errorf("Status = %v, want the error of the lookup and that of the listing", err)
			}
		})
	}
}

// TestAnEmptyDeviceStaysARawVolume: a device that is there and silent twice is raw, and a tag on it is wrong.
func TestAnEmptyDeviceStaysARawVolume(t *testing.T) {
	ctx := context.Background()
	for method, call := range map[string]func(*Provider) error{
		"Attach": func(p *Provider) error {
			info, err := p.Attach(ctx, "data", "node-a")
			if err == nil && info.DevicePath != dataDevice {
				t.Errorf("DevicePath = %q, want %q", info.DevicePath, dataDevice)
			}
			return err
		},
		"Detach": func(p *Provider) error { return p.Detach(ctx, "data", "node-a") },
		"Resize": func(p *Provider) error { return p.Resize(ctx, "data", 2*gib) },
	} {
		t.Run(method, func(t *testing.T) {
			runner := newFakeRunner().withLVs(lvFixture{
				Name: "data", SizeBytes: gib, Active: true,
				Tags: []string{encryptedTagFor(luksHeaderBytes)},
			})
			if err := call(newTestProvider(t, runner, withKey)); err != nil {
				t.Fatalf("%s: %v", method, err)
			}
			if n := runner.probesOf(dataDevice); n < 2 {
				t.Errorf("%s acted on an empty answer after %d probe, want a second one", method, n)
			}
			assertLine(t, runner, "lvchange --deltag blockstore.luks-header=16777216 vg0/data")
			assertNoLine(t, runner, "luks open "+dataDevice+" bs-vg0_data")
		})
	}
}

// TestAMissingDeviceIsNoRawVolume: with no tag to protect, the answer is still about nothing.
func TestAMissingDeviceIsNoRawVolume(t *testing.T) {
	ctx := context.Background()
	for method, call := range map[string]func(*Provider) error{
		"Attach": func(p *Provider) error { _, err := p.Attach(ctx, "data", "node-a"); return err },
		"Detach": func(p *Provider) error { return p.Detach(ctx, "data", "node-a") },
		"Resize": func(p *Provider) error { return p.Resize(ctx, "data", 2*gib) },
	} {
		t.Run(method, func(t *testing.T) {
			runner := newFakeRunner().
				withLVs(lvFixture{Name: "data", SizeBytes: gib, Active: true}).
				failMountTable(&mountinfo.DeviceError{Path: dataDevice, Err: os.ErrNotExist})

			err := call(newTestProvider(t, runner, withKey))
			var failed *LVMError
			if !errors.As(err, &failed) || failed.Op != opProbe || failed.Ref != dataDevice || !errors.Is(err, fs.ErrNotExist) {
				t.Errorf("%s = %v, want an LVMError for %s with fs.ErrNotExist", method, err, dataDevice)
			}
			runner.mustNotRun(t, "lvextend")
		})
	}
}

// TestSettledFSType: only an empty answer costs a second probe, and it needs the device before and after that.
func TestSettledFSType(t *testing.T) {
	missing := &mountinfo.DeviceError{Path: dataDevice, Err: os.ErrNotExist}
	for name, tc := range map[string]struct {
		runner *fakeRunner
		want   string
		probes int
		err    error
	}{
		"found at once":           {runner: luksVolume(true), want: fsTypeLUKS, probes: 1},
		"found by the second":     {runner: luksVolume(true, 1), want: fsTypeLUKS, probes: 2},
		"empty":                   {runner: newFakeRunner(), probes: 2},
		"missing":                 {runner: newFakeRunner().failMountTable(missing), probes: 1, err: fs.ErrNotExist},
		"gone at the second look": {runner: newFakeRunner().failMountTableAfter(1, missing), probes: 2, err: fs.ErrNotExist},
	} {
		t.Run(name, func(t *testing.T) {
			got, err := newTestProvider(t, tc.runner).settledFSType(context.Background(), dataDevice)
			if got != tc.want || !errors.Is(err, tc.err) {
				t.Errorf("settledFSType = %q, %v, want %q, %v", got, err, tc.want, tc.err)
			}
			if n := tc.runner.probesOf(dataDevice); n != tc.probes {
				t.Errorf("%d probes, want %d", n, tc.probes)
			}
		})
	}
}

// TestATypeOnAPathThatIsNoDeviceIsRefused: blkid reads a regular file as readily as a device, so an image at the
// volume's path would be handed out as the volume, or cost the real one its header tag.
func TestATypeOnAPathThatIsNoDeviceIsRefused(t *testing.T) {
	ctx := context.Background()
	calls := map[string]func(*Provider) (string, error){
		"Attach": func(p *Provider) (string, error) {
			info, err := p.Attach(ctx, "data", "node-a")
			return info.DevicePath, err
		},
		"Detach": func(p *Provider) (string, error) { return "", p.Detach(ctx, "data", "node-a") },
		"Resize": func(p *Provider) (string, error) { return "", p.Resize(ctx, "data", 2*gib) },
	}
	tables := map[string]error{
		"own table":      &mountinfo.DeviceError{Path: dataDevice, Err: mountinfo.ErrNotBlockDevice},
		"caller's table": &fs.PathError{Op: "stat", Path: dataDevice, Err: mountinfo.ErrNotBlockDevice},
	}
	for _, fsType := range []string{"ext4", fsTypeLUKS} {
		for probe, silent := range map[string][]int{"first probe": nil, "second probe": {1}} {
			for table, cause := range tables {
				for method, call := range calls {
					t.Run(strings.Join([]string{method, fsType, probe, table}, "/"), func(t *testing.T) {
						runner := luksVolume(true).withOpenMappings("bs-vg0_data").
							withBlkid(map[string]string{dataDevice: fsType, dataMapping: "ext4"}).
							silenceProbes(dataDevice, silent...).
							failMountTable(cause)

						device, err := call(newTestProvider(t, runner, withKey))
						var failed *LVMError
						if !errors.As(err, &failed) || failed.Op != opProbe || failed.Ref != dataDevice ||
							!errors.Is(err, mountinfo.ErrNotBlockDevice) {
							t.Errorf("%s = %v, want an LVMError for %s with ErrNotBlockDevice", method, err, dataDevice)
						}
						if device != "" {
							t.Errorf("%s returned the device %q", method, device)
						}
						assertTagKept(t, runner)
						runner.mustNotRun(t, "lvextend")
						assertNoLine(t, runner, "luks close bs-vg0_data")
					})
				}
			}
		}
	}
}

// TestATypeFoundByTheSecondProbeNeedsTheDeviceToo: the path can stop being a device between the two probes.
func TestATypeFoundByTheSecondProbeNeedsTheDeviceToo(t *testing.T) {
	runner := luksVolume(true, 1).
		failMountTableAfter(1, &mountinfo.DeviceError{Path: dataDevice, Err: mountinfo.ErrNotBlockDevice})

	fsType, err := newTestProvider(t, runner).settledFSType(context.Background(), dataDevice)
	if fsType != "" || !errors.Is(err, mountinfo.ErrNotBlockDevice) {
		t.Errorf("settledFSType = %q, %v, want no type and ErrNotBlockDevice", fsType, err)
	}
}

// TestATypeCountsWhenTheMountTableCannotBeRead: such a table says nothing about the device, and the
// path is one.
func TestATypeCountsWhenTheMountTableCannotBeRead(t *testing.T) {
	ctx := context.Background()
	for table, cause := range map[string]error{
		"unreadable": &mountinfo.ReadError{Path: mountinfo.ProcPath, Err: os.ErrPermission},
		"no lookup":  errNoLookup,
	} {
		for fsType, want := range map[string]string{"ext4": dataDevice, fsTypeLUKS: dataMapping} {
			t.Run(table+"/"+fsType, func(t *testing.T) {
				var tags []string
				if fsType == fsTypeLUKS {
					tags = []string{encryptedTagFor(luksHeaderBytes)}
				}
				runner := luksVolume(true).
					withLVs(lvFixture{Name: "data", SizeBytes: gib + luksHeaderBytes, Active: true, Tags: tags}).
					withBlkid(map[string]string{dataDevice: fsType, dataMapping: "ext4"}).
					failMountTable(cause)
				p := newTestProvider(t, runner, withKey)

				info, err := p.Attach(ctx, "data", "node-a")
				if err != nil || info.DevicePath != want {
					t.Errorf("Attach = %q, %v, want %q", info.DevicePath, err, want)
				}
				if err := p.Detach(ctx, "data", "node-a"); err != nil {
					t.Errorf("Detach: %v", err)
				}
				assertTagKept(t, runner)
				if n := runner.probesOf(dataDevice); n != 2 {
					t.Errorf("%d probes, want one for each call", n)
				}
			})
		}
	}
}

// TestAPathThatIsNoDeviceIsRefusedWhenTheMountTableFails: blkid reads an image in a regular file, and wipefs lists
// nothing on an empty one, so with a table that never looked at the path only the path itself shows what it is.
func TestAPathThatIsNoDeviceIsRefusedWhenTheMountTableFails(t *testing.T) {
	ctx := context.Background()
	calls := map[string]func(*Provider) (string, error){
		"Attach": func(p *Provider) (string, error) {
			info, err := p.Attach(ctx, "data", "node-a")
			return info.DevicePath, err
		},
		"Detach": func(p *Provider) (string, error) { return "", p.Detach(ctx, "data", "node-a") },
		"Resize": func(p *Provider) (string, error) { return "", p.Resize(ctx, "data", 2*gib) },
	}
	tables := map[string]error{
		"unreadable": &mountinfo.ReadError{Path: mountinfo.ProcPath, Err: os.ErrPermission},
		"no lookup":  errNoLookup,
	}
	paths := map[string]error{"regular file": mountinfo.ErrNotBlockDevice, "missing": fs.ErrNotExist}
	for answer, fsType := range map[string]string{"ext4": "ext4", fsTypeLUKS: fsTypeLUKS, "empty": ""} {
		for table, tableErr := range tables {
			for path, cause := range paths {
				for method, call := range calls {
					t.Run(strings.Join([]string{method, answer, table, path}, "/"), func(t *testing.T) {
						types := map[string]string{dataMapping: "ext4"}
						if fsType != "" {
							types[dataDevice] = fsType
						}
						runner := luksVolume(true).withOpenMappings("bs-vg0_data").withBlkid(types).failMountTable(tableErr)
						p := newTestProvider(t, runner, withKey)
						p.deviceNumber = func(path string) (uint32, uint32, error) {
							return 0, 0, &mountinfo.DeviceError{Path: path, Err: cause}
						}

						device, err := call(p)
						var failed *LVMError
						if !errors.As(err, &failed) || failed.Op != opProbe || failed.Ref != dataDevice || !errors.Is(err, cause) {
							t.Errorf("%s = %v, want an LVMError for %s with %v", method, err, dataDevice, cause)
						}
						if device != "" {
							t.Errorf("%s returned the device %q", method, device)
						}
						assertTagKept(t, runner)
						runner.mustNotRun(t, "lvextend")
						assertNoLine(t, runner, "luks close bs-vg0_data")
					})
				}
			}
		}
	}
}

// TestNewChecksThePathItself: the check that New sets reads the host, where the other tests replace it.
func TestNewChecksThePathItself(t *testing.T) {
	image := filepath.Join(t.TempDir(), "image")
	if err := os.WriteFile(image, []byte("ext4"), 0o600); err != nil {
		t.Fatal(err)
	}
	for name, types := range map[string]map[string]string{"ext4": {image: "ext4"}, "empty": {}} {
		t.Run(name, func(t *testing.T) {
			runner := newFakeRunner().withBlkid(types).failMountTable(errNoLookup)
			p, err := New(Options{
				VolumeGroup: "vg0", NodeID: "node-a", LockDir: t.TempDir(), Preflight: PreflightOff,
				Runner: runner, Mounter: runner, MountTable: runner, BlockDevices: runner, luks: runner,
			})
			if err != nil {
				t.Fatalf("New: %v", err)
			}

			fsType, err := p.settledFSType(context.Background(), image)
			var failed *LVMError
			if fsType != "" || !errors.As(err, &failed) || failed.Op != opProbe || failed.Ref != image ||
				!errors.Is(err, mountinfo.ErrNotBlockDevice) {
				t.Errorf("settledFSType = %q, %v, want an LVMError for %s with ErrNotBlockDevice", fsType, err, image)
			}
		})
	}
}

// TestThePathIsCheckedOnlyWhenTheTableSaysNothingAboutIt: an answer of the table about the device stands.
func TestThePathIsCheckedOnlyWhenTheTableSaysNothingAboutIt(t *testing.T) {
	for name, tc := range map[string]struct {
		tableErr error
		checks   int
	}{
		"found":     {nil, 0},
		"missing":   {&mountinfo.DeviceError{Path: dataDevice, Err: os.ErrNotExist}, 0},
		"canceled":  {context.Canceled, 0},
		"timed out": {context.DeadlineExceeded, 0},
		"no lookup": {errNoLookup, 1},
	} {
		t.Run(name, func(t *testing.T) {
			p := newTestProvider(t, luksVolume(true).failMountTable(tc.tableErr))
			var checked []string
			p.deviceNumber = func(path string) (uint32, uint32, error) {
				checked = append(checked, path)
				return 253, 0, nil
			}

			_, err := p.settledFSType(context.Background(), dataDevice)
			if wantErr := tc.tableErr != nil && tc.checks == 0; (err != nil) != wantErr {
				t.Errorf("settledFSType error = %v, want an error: %t", err, wantErr)
			}
			if want := slices.Repeat([]string{dataDevice}, tc.checks); !slices.Equal(checked, want) {
				t.Errorf("checked %q, want %q", checked, want)
			}
		})
	}
}

// TestATypeDoesNotCountWhenTheContextEnded: the lookup ended before it looked at the device.
func TestATypeDoesNotCountWhenTheContextEnded(t *testing.T) {
	for _, fsType := range []string{"ext4", fsTypeLUKS} {
		t.Run(fsType, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			runner := luksVolume(true).on("blkid", func([]string, []byte) ([]byte, error) {
				cancel()
				return []byte("TYPE=" + fsType + "\n"), nil
			})
			p := newTestProvider(t, runner, withKey, func(o *Options) { o.MountTable = mountinfo.System{} })

			got, err := p.settledFSType(ctx, dataDevice)
			var failed *LVMError
			if got != "" || !errors.As(err, &failed) || failed.Ref != dataDevice || !errors.Is(err, context.Canceled) {
				t.Errorf("settledFSType = %q, %v, want an LVMError for %s with context.Canceled", got, err, dataDevice)
			}
		})
	}
}

// endableContext ends with the error a test gives it, so running out of time needs no clock.
type endableContext struct {
	context.Context
	done chan struct{}
	err  atomic.Pointer[error]
}

func newEndableContext() *endableContext {
	return &endableContext{Context: context.Background(), done: make(chan struct{})}
}

func (c *endableContext) end(err error) {
	if c.err.CompareAndSwap(nil, &err) {
		close(c.done)
	}
}

func (c *endableContext) Done() <-chan struct{} { return c.done }

func (c *endableContext) Err() error {
	if err := c.err.Load(); err != nil {
		return *err
	}
	return nil
}

// lookedUpTable answers each lookup of a probed device with err, and calls during first, as the kernel's table does
// not look at the context while it reads.
type lookedUpTable struct {
	*fakeRunner
	during func()
	err    error
}

func (l lookedUpTable) MountPointsFor(ctx context.Context, device string) ([]string, error) {
	if l.probesOf(device) == 0 {
		return l.fakeRunner.MountPointsFor(ctx, device)
	}
	l.during()
	return nil, l.err
}

// TestAContextThatEndsDuringTheLookupIsReported: neither the table nor the check of the path looks at the context, so
// their answers would count for a caller that is gone.
func TestAContextThatEndsDuringTheLookupIsReported(t *testing.T) {
	calls := map[string]func(context.Context, *Provider) (string, error){
		"Attach": func(ctx context.Context, p *Provider) (string, error) {
			info, err := p.Attach(ctx, "data", "node-a")
			return info.DevicePath, err
		},
		"Detach": func(ctx context.Context, p *Provider) (string, error) { return "", p.Detach(ctx, "data", "node-a") },
		"Resize": func(ctx context.Context, p *Provider) (string, error) { return "", p.Resize(ctx, "data", 2*gib) },
	}
	missing := &mountinfo.DeviceError{Path: dataDevice, Err: os.ErrNotExist}
	noDevice := &mountinfo.DeviceError{Path: dataDevice, Err: mountinfo.ErrNotBlockDevice}
	for name, tc := range map[string]struct {
		tableErr, checkErr error
		duringCheck        bool
		want               []error
	}{
		"the table succeeds":             {},
		"the table fails":                {tableErr: errNoLookup, want: []error{errNoLookup}},
		"the table finds no device":      {tableErr: missing, want: []error{fs.ErrNotExist}},
		"the check of the path succeeds": {tableErr: errNoLookup, duringCheck: true, want: []error{errNoLookup}},
		"the check of the path refuses it": {
			tableErr: errNoLookup, checkErr: noDevice, duringCheck: true,
			want: []error{errNoLookup, mountinfo.ErrNotBlockDevice},
		},
	} {
		for volume, tags := range map[string][]string{"untagged": nil, "tagged": {encryptedTagFor(luksHeaderBytes)}} {
			for _, cause := range []error{context.Canceled, context.DeadlineExceeded} {
				for method, call := range calls {
					t.Run(strings.Join([]string{method, name, volume, cause.Error()}, "/"), func(t *testing.T) {
						ctx := newEndableContext()
						runner := newFakeRunner().
							withLVs(lvFixture{Name: "data", SizeBytes: gib, Active: true, Tags: tags}).
							withBlkid(map[string]string{dataDevice: "ext4"})
						end := func() { ctx.end(cause) }
						table := lookedUpTable{fakeRunner: runner, during: end, err: tc.tableErr}
						if tc.duringCheck {
							table.during = func() {}
						}
						p := newTestProvider(t, runner, withKey, func(o *Options) { o.MountTable = table })
						checks := 0
						p.deviceNumber = func(string) (uint32, uint32, error) {
							checks++
							end()
							return 253, 0, tc.checkErr
						}

						device, err := call(ctx, p)
						var failed *LVMError
						if !errors.As(err, &failed) || failed.Op != opProbe || failed.Ref != dataDevice {
							t.Errorf("%s = %v, want an LVMError for %s", method, err, dataDevice)
						}
						for _, want := range append([]error{cause}, tc.want...) {
							if !errors.Is(err, want) {
								t.Errorf("%s = %v, want it to match %v", method, err, want)
							}
						}
						if device != "" {
							t.Errorf("%s returned the device %q", method, device)
						}
						if (checks > 0) != tc.duringCheck {
							t.Errorf("the path was checked %d times, want a check: %t", checks, tc.duringCheck)
						}
						assertTagKept(t, runner)
						runner.mustNotRun(t, "lvextend")
					})
				}
			}
		}
	}
}

// TestTheProbeAsksWipefsOnlyAboutAnEmptyAnswer pins the commands: the low-level probe of blkid, which uses no
// cached answer, and the listing that tells an empty device from one with conflicting signatures.
func TestTheProbeAsksWipefsOnlyAboutAnEmptyAnswer(t *testing.T) {
	const blkid, wipefs = "blkid -p -o export " + dataDevice, "wipefs --no-act --noheadings " + dataDevice
	for name, tc := range map[string]struct {
		runner *fakeRunner
		want   []string
	}{
		"known":               {luksVolume(true), []string{blkid}},
		"known by the second": {luksVolume(true, 1), []string{blkid, blkid}},
		"empty":               {newFakeRunner(), []string{blkid, blkid, wipefs}},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := newTestProvider(t, tc.runner).settledFSType(context.Background(), dataDevice); err != nil {
				t.Fatalf("settledFSType: %v", err)
			}
			if got := tc.runner.lines(); !slices.Equal(got, tc.want) {
				t.Errorf("commands = %q, want %q", got, tc.want)
			}
		})
	}
}

// TestAVolumeWithUnidentifiedContentIsNotRaw: taken for raw, an encrypted volume would lose its tag and be handed
// out or restored as plaintext.
func TestAVolumeWithUnidentifiedContentIsNotRaw(t *testing.T) {
	ctx := context.Background()
	calls := map[string]struct {
		device string
		call   func(*Provider) error
	}{
		"Attach":  {dataDevice, func(p *Provider) error { _, err := p.Attach(ctx, "data", "node-a"); return err }},
		"Detach":  {dataDevice, func(p *Provider) error { return p.Detach(ctx, "data", "node-a") }},
		"Resize":  {dataDevice, func(p *Provider) error { return p.Resize(ctx, "data", 2*gib) }},
		"restore": {snapDevice, func(p *Provider) error { _, err := p.Provision(ctx, restoreSpec); return err }},
	}
	hasExit := func(name string, code int) func(error) bool {
		return func(err error) bool {
			exit, ok := asExitError(err)
			return ok && exit.Name == name && exit.Code == code
		}
	}
	for name, tc := range map[string]struct {
		script func(r *fakeRunner, device string)
		cause  func(error) bool
	}{
		"signatures listed": {
			script: func(r *fakeRunner, device string) { r.withSignatures(device, extAndJFS) },
			cause:  func(err error) bool { return errors.Is(err, ErrDeviceHasSignatures) },
		},
		"blkid exits with 8": {
			script: func(r *fakeRunner, _ string) { r.fail("blkid", 8, "") },
			cause:  hasExit("blkid", 8),
		},
		"wipefs failed": {
			script: func(r *fakeRunner, device string) {
				r.fail("wipefs", 1, "wipefs: error: "+device+": probing initialization failed: Permission denied")
			},
			cause: hasExit("wipefs", 1),
		},
	} {
		for method, c := range calls {
			t.Run(method+"/"+name, func(t *testing.T) {
				fixtures := []lvFixture{{
					Name: "data", SizeBytes: gib, Active: true, Tags: []string{encryptedTagFor(luksHeaderBytes)},
				}}
				if c.device == snapDevice {
					fixtures = snapshotFixtures()
				}
				runner := newFakeRunner().withLVs(fixtures...)
				tc.script(runner, c.device)

				err := c.call(newTestProvider(t, runner, withKey))
				var failed *LVMError
				if !errors.As(err, &failed) || failed.Op != opProbe || failed.Ref != c.device || !tc.cause(err) {
					t.Errorf("%s = %v, want an LVMError for %s with its cause", method, err, c.device)
				}
				assertTagKept(t, runner)
				assertNothingCopied(t, runner)
				runner.mustNotRun(t, "lvextend")
				runner.mustNotRun(t, "lvcreate")
			})
		}
	}
}

// TestAnAmbivalentProbeMatchesErrDeviceHasSignatures: the manual page of blkid gives exit 8 for signatures that
// conflict, with or without a text. No other failure of blkid says that.
func TestAnAmbivalentProbeMatchesErrDeviceHasSignatures(t *testing.T) {
	for name, tc := range map[string]struct {
		exit      ExitError
		conflicts bool
	}{
		"ambivalent":             {ExitError{Name: "blkid", Code: 8}, true},
		"ambivalent with a text": {ExitError{Name: "blkid", Code: 8, Stderr: "ambivalent result"}, true},
		"usage error":            {ExitError{Name: "blkid", Code: 4}, false},
		"could not open":         {ExitError{Name: "blkid", Code: blkidNoSignature, Stderr: "Permission denied"}, false},
	} {
		t.Run(name, func(t *testing.T) {
			runner := newFakeRunner().fail("blkid", tc.exit.Code, tc.exit.Stderr)

			_, err := newTestProvider(t, runner).settledFSType(context.Background(), dataDevice)
			var failed *LVMError
			if !errors.As(err, &failed) || failed.Op != opProbe || failed.Ref != dataDevice {
				t.Fatalf("settledFSType = %v, want an LVMError for %s", err, dataDevice)
			}
			if got := errors.Is(err, ErrDeviceHasSignatures); got != tc.conflicts {
				t.Errorf("%v matches ErrDeviceHasSignatures: %t, want %t", err, got, tc.conflicts)
			}
			if exit, ok := asExitError(err); !ok || exit.Code != tc.exit.Code || exit.Stderr != tc.exit.Stderr {
				t.Errorf("%v does not keep the ExitError of blkid", err)
			}
		})
	}
}

// errNoLookup is a mount table that fails before it looks at the device.
var errNoLookup = errors.New("the mount table is not available")

// TestAMissingDeviceIsNotRawWhenTheMountTableFails: a table that never looked at the device does not show that it is
// there, and blkid is silent about a missing one.
func TestAMissingDeviceIsNotRawWhenTheMountTableFails(t *testing.T) {
	ctx := context.Background()
	for method, tc := range map[string]struct {
		device string
		call   func(*Provider) error
	}{
		"Attach":  {dataDevice, func(p *Provider) error { _, err := p.Attach(ctx, "data", "node-a"); return err }},
		"Detach":  {dataDevice, func(p *Provider) error { return p.Detach(ctx, "data", "node-a") }},
		"Resize":  {dataDevice, func(p *Provider) error { return p.Resize(ctx, "data", 2*gib) }},
		"restore": {snapDevice, func(p *Provider) error { _, err := p.Provision(ctx, restoreSpec); return err }},
	} {
		t.Run(method, func(t *testing.T) {
			fixtures := []lvFixture{{
				Name: "data", SizeBytes: gib, Active: true, Tags: []string{encryptedTagFor(luksHeaderBytes)},
			}}
			if tc.device == snapDevice {
				fixtures = snapshotFixtures()
			}
			runner := newFakeRunner().withLVs(fixtures...).failMountTable(errNoLookup).
				fail("wipefs", 1, "wipefs: error: "+tc.device+": probing initialization failed: No such file or directory")

			err := tc.call(newTestProvider(t, runner, withKey))
			var failed *LVMError
			if !errors.As(err, &failed) || failed.Op != opProbe || failed.Ref != tc.device {
				t.Errorf("%s = %v, want an LVMError for %s", method, err, tc.device)
			}
			assertTagKept(t, runner)
			assertNothingCopied(t, runner)
			runner.mustNotRun(t, "lvextend")
			runner.mustNotRun(t, "lvcreate")
		})
	}
}

// TestMountRefusesAMappingWithUnidentifiedContent: the volume is a known container, and what is inside is not.
func TestMountRefusesAMappingWithUnidentifiedContent(t *testing.T) {
	runner := luksVolume(true).withOpenMappings("bs-vg0_data").
		withBlkid(map[string]string{dataDevice: fsTypeLUKS}).
		withSignatures(dataMapping, extAndJFS)
	p := newTestProvider(t, runner, withKey)

	err := p.Mount(context.Background(), "data", "/mnt/data", common.MountOptions{})
	var failed *LVMError
	if !errors.As(err, &failed) || failed.Ref != dataMapping || !errors.Is(err, ErrDeviceHasSignatures) {
		t.Errorf("Mount = %v, want an LVMError for %s with ErrDeviceHasSignatures", err, dataMapping)
	}
	if calls := runner.mountCalls(); len(calls) != 0 {
		t.Errorf("mounts = %+v, want none", calls)
	}
}

const snapDevice = "/dev/vg0/data" + snapSeparator + "nightly"

// restoreSpec asks for a restore of the snapshot in snapshotFixtures.
var restoreSpec = common.VolumeSpec{
	Name: "restored", SizeBytes: gib, SourceSnapshotID: common.SnapshotID("data" + snapSeparator + "nightly"),
}

// TestRestoreOfAnEncryptedSnapshotWhoseFirstProbeWasSilent: taken for plaintext, the image would be copied with no
// key check and the restored volume would carry no tag.
func TestRestoreOfAnEncryptedSnapshotWhoseFirstProbeWasSilent(t *testing.T) {
	for name, configure := range map[string]func(*Options){"plain provider": withKey, "encrypting provider": encrypted} {
		t.Run(name, func(t *testing.T) {
			runner := newFakeRunner().withLVs(snapshotFixtures()...).
				withBlkid(map[string]string{snapDevice: fsTypeLUKS}).
				silenceProbes(snapDevice, 1)
			p := newTestProvider(t, runner, configure)

			if _, err := p.Provision(context.Background(), restoreSpec); err != nil {
				t.Fatalf("Provision: %v", err)
			}
			assertLine(t, runner, "luks test-key "+snapDevice)
			assertCopied(t, runner, snapDevice, "/dev/vg0/restored")
			assertLine(t, runner, "lvchange --addtag blockstore.luks-header=16777216 vg0/restored")
		})
	}
}

func TestRestoreRefusesASnapshotWhoseDeviceIsMissing(t *testing.T) {
	runner := newFakeRunner().withLVs(snapshotFixtures()...).
		failMountTable(&mountinfo.DeviceError{Path: snapDevice, Err: os.ErrNotExist})
	p := newTestProvider(t, runner, withKey)

	_, err := p.Provision(context.Background(), restoreSpec)
	var failed *LVMError
	if !errors.As(err, &failed) || failed.Op != opProbe || failed.Ref != snapDevice || !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("Provision = %v, want an LVMError for %s with fs.ErrNotExist", err, snapDevice)
	}
	runner.mustNotRun(t, "lvcreate")
	assertNothingCopied(t, runner)
	// The origin was inactive before the look and is again.
	assertLine(t, runner, "lvchange --activate n --yes vg0/data")
}

// TestRestoreOfAPlainSnapshotCarriesNoTag: a snapshot with a filesystem and one that is empty are both plaintext.
func TestRestoreOfAPlainSnapshotCarriesNoTag(t *testing.T) {
	for name, types := range map[string]map[string]string{"ext4": {snapDevice: "ext4"}, "empty": nil} {
		t.Run(name, func(t *testing.T) {
			runner := newFakeRunner().withLVs(snapshotFixtures()...).withBlkid(types)
			p := newTestProvider(t, runner, withKey)

			if _, err := p.Provision(context.Background(), restoreSpec); err != nil {
				t.Fatalf("Provision: %v", err)
			}
			assertCopied(t, runner, snapDevice, "/dev/vg0/restored")
			assertNoLine(t, runner, "luks test-key "+snapDevice)
			assertNoLine(t, runner, "lvchange --addtag blockstore.luks-header=16777216 vg0/restored")
		})
	}
}

// endedLookup is a mount table whose lookup finds the context over, as the running system's does before it looks
// at the device.
type endedLookup struct {
	*fakeRunner
	err error
}

func (l endedLookup) MountPointsFor(context.Context, string) ([]string, error) {
	return nil, &mountinfo.ReadError{Path: mountinfo.ProcPath, Err: l.err}
}

// TestALookupThatEndedEarlyIdentifiesNoDevice: the table was not read and the device was not looked at.
func TestALookupThatEndedEarlyIdentifiesNoDevice(t *testing.T) {
	for name, tc := range map[string]struct {
		tags []string
		call func(context.Context, *Provider) error
	}{
		"Resize of a raw volume": {
			call: func(ctx context.Context, p *Provider) error { return p.Resize(ctx, "data", 2*gib) },
		},
		"Resize of a tagged volume": {
			tags: []string{encryptedTagFor(luksHeaderBytes)},
			call: func(ctx context.Context, p *Provider) error { return p.Resize(ctx, "data", 2*gib) },
		},
		"Attach": {
			tags: []string{encryptedTagFor(luksHeaderBytes)},
			call: func(ctx context.Context, p *Provider) error { _, err := p.Attach(ctx, "data", "node-a"); return err },
		},
		"Detach": {
			tags: []string{encryptedTagFor(luksHeaderBytes)},
			call: func(ctx context.Context, p *Provider) error { return p.Detach(ctx, "data", "node-a") },
		},
	} {
		for _, cause := range []error{context.Canceled, context.DeadlineExceeded} {
			t.Run(name+"/"+cause.Error(), func(t *testing.T) {
				runner := newFakeRunner().
					withLVs(lvFixture{Name: "data", SizeBytes: gib, Active: true, Tags: tc.tags})
				p := newTestProvider(t, runner, withKey, func(o *Options) { o.MountTable = endedLookup{runner, cause} })

				err := tc.call(context.Background(), p)
				var failed *LVMError
				if !errors.As(err, &failed) || failed.Op != opProbe || failed.Ref != dataDevice || !errors.Is(err, cause) {
					t.Errorf("%s = %v, want an LVMError for %s with %v", name, err, dataDevice, cause)
				}
				assertTagKept(t, runner)
				runner.mustNotRun(t, "lvextend")
			})
		}
	}
}

// TestACancellationBetweenTheProbeAndTheLookupIsReported uses the running system's table, which checks the context
// before the device.
func TestACancellationBetweenTheProbeAndTheLookupIsReported(t *testing.T) {
	for method, call := range map[string]func(context.Context, *Provider) error{
		"Resize": func(ctx context.Context, p *Provider) error { return p.Resize(ctx, "data", 2*gib) },
		"Detach": func(ctx context.Context, p *Provider) error { return p.Detach(ctx, "data", "node-a") },
	} {
		t.Run(method, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			runner := newFakeRunner().withLVs(lvFixture{
				Name: "data", SizeBytes: gib, Active: true, Tags: []string{encryptedTagFor(luksHeaderBytes)},
			})
			runner.on("blkid", func(args []string, _ []byte) ([]byte, error) {
				cancel()
				return nil, &ExitError{Name: "blkid", Args: args, Code: blkidNoSignature}
			})
			p := newTestProvider(t, runner, withKey, func(o *Options) { o.MountTable = mountinfo.System{} })

			if err := call(ctx, p); !errors.Is(err, context.Canceled) {
				t.Errorf("%s = %v, want context.Canceled", method, err)
			}
			assertTagKept(t, runner)
			runner.mustNotRun(t, "lvextend")
		})
	}
}
