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
	"strings"
	"testing"
)

// scriptedBackend answers Mapping, Identity, DataOffset and HeaderUUID from fixed values,
// so every shape MeasureMapping has to refuse can be produced on demand — none
// of them can be made on a real host without a kernel that misbehaves.
type scriptedBackend struct {
	Backend // nil: every method not scripted here panics, which is the point

	info      MappingInfo
	exists    bool
	mapErr    error
	identity  string
	offset    int64
	offsetErr error
	header    string // the UUID in the header
	headerOn  string // the device the header is read from, when that is not identity
	headerErr error
}

func (s scriptedBackend) Mapping(context.Context, string) (MappingInfo, bool, error) {
	return s.info, s.exists, s.mapErr
}

func (s scriptedBackend) Identity(context.Context, string) (string, error) { return s.identity, nil }

func (s scriptedBackend) DataOffset(context.Context, string) (int64, error) {
	return s.offset, s.offsetErr
}

func (s scriptedBackend) HeaderUUID(context.Context, string) (string, string, error) {
	if s.headerOn != "" {
		return s.header, s.headerOn, s.headerErr
	}
	return s.header, s.identity, s.headerErr
}

// zeroHeader is the UUID of a header in these tests, and zeroMapping is how the UUID of a
// mapping of that header starts.
const (
	zeroHeader  = "00000000-0000-0000-0000-000000000000"
	zeroMapping = "CRYPT-LUKS2-00000000000000000000000000000000-"
)

// TestIsOpenRefusesAHeaderFromAnotherDevice has the path lead to another device between the
// look at its identity and the read of its header. The UUIDs match, as a copy's do.
func TestIsOpenRefusesAHeaderFromAnotherDevice(t *testing.T) {
	for headerOn, want := range map[string]bool{"fd:7": true, "fd:8": false} {
		m := NewManager(scriptedBackend{exists: true, identity: "fd:7", header: zeroHeader, headerOn: headerOn,
			info: MappingInfo{BackingID: "fd:7", UUID: zeroMapping + "bs-vg0_data"}}, nil, "bs-vg0_", "test")
		open, err := m.IsOpen(context.Background(), "data", "/dev/vg0/data")
		if open != want || (err == nil) != want {
			t.Errorf("header read from %s: IsOpen = %v, %v, want %v", headerOn, open, err, want)
		}
	}
}

// TestMeasureMappingDecidesFreshnessAndRefusesWhatItCannotSize covers fresh, stale and every refused shape.
func TestMeasureMappingDecidesFreshnessAndRefusesWhatItCannotSize(t *testing.T) {
	const (
		header = int64(HeaderBytes)
		usable = int64(1) << 30
		device = usable + header
	)
	const uuid = zeroMapping + ReplicatedMappingPrefix + "vg0.vol1"
	fresh := MappingInfo{BackingID: "fd:7", UUID: uuid, SizeBytes: usable, BackingSizeBytes: device}

	m := func(b scriptedBackend) *Manager {
		return NewManager(b, nil, ReplicatedMappingPrefix+"vg0.", "test")
	}
	ok := func(info MappingInfo) scriptedBackend {
		return scriptedBackend{info: info, exists: true, identity: "fd:7", offset: header, header: zeroHeader}
	}

	t.Run("a mapping that covers its device is fresh", func(t *testing.T) {
		size, err := m(ok(fresh)).MeasureMapping(context.Background(), "vol1", "/dev/drbd0")
		if err != nil {
			t.Fatalf("MeasureMapping: %v", err)
		}
		if size.Stale() {
			t.Errorf("Stale() = true for %+v", size)
		}
		if size.MappingBytes != usable || size.DataBytes != usable {
			t.Errorf("MeasureMapping = %+v, want mapping and data both %d", size, usable)
		}
	})

	t.Run("a device that grew under the mapping makes it stale", func(t *testing.T) {
		grown := fresh
		grown.BackingSizeBytes = device + (512 << 20)
		size, err := m(ok(grown)).MeasureMapping(context.Background(), "vol1", "/dev/drbd0")
		if err != nil {
			t.Fatalf("MeasureMapping: %v", err)
		}
		if !size.Stale() {
			t.Errorf("Stale() = false for %+v: the device is larger than the mapping by half a GiB", size)
		}
		if size.DataBytes != usable+(512<<20) {
			t.Errorf("DataBytes = %d, want %d", size.DataBytes, usable+(512<<20))
		}
	})

	refusals := map[string]struct {
		backend scriptedBackend
		want    string
	}{
		"no mapping is open": {
			backend: scriptedBackend{exists: false, identity: "fd:7", offset: header},
			want:    "no open mapping",
		},
		"the mapping is over another device": {
			backend: scriptedBackend{info: fresh, exists: true, identity: "fd:8", offset: header},
			want:    "not over this volume",
		},
		"the mapping cannot be looked up": {
			backend: scriptedBackend{mapErr: errors.New("dm ioctl failed"), identity: "fd:7", offset: header},
			want:    "dm ioctl failed",
		},
		"the header's data offset cannot be read": {
			backend: scriptedBackend{info: fresh, exists: true, identity: "fd:7", header: zeroHeader, offsetErr: errors.New("header unreadable")},
			want:    "header unreadable",
		},
		"the mapping reports no length": {
			backend: ok(MappingInfo{BackingID: "fd:7", UUID: uuid, SizeBytes: 0, BackingSizeBytes: device}),
			want:    "cannot be right",
		},
		"the device is no larger than its header": {
			backend: ok(MappingInfo{BackingID: "fd:7", UUID: uuid, SizeBytes: usable, BackingSizeBytes: header}),
			want:    "no larger than its own",
		},
		"the device shrank under the mapping": {
			backend: ok(MappingInfo{BackingID: "fd:7", UUID: uuid, SizeBytes: usable, BackingSizeBytes: device - 4096}),
			want:    "shrank under a live mapping",
		},
	}
	for name, tc := range refusals {
		t.Run(name, func(t *testing.T) {
			size, err := m(tc.backend).MeasureMapping(context.Background(), "vol1", "/dev/drbd0")
			if err == nil {
				t.Fatalf("MeasureMapping = %+v, want a refusal", size)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Errorf("MeasureMapping = %v, want it to say %q", err, tc.want)
			}
			if size != (MappingSize{}) {
				t.Errorf("a refusal returned a measurement: %+v", size)
			}
		})
	}
}

// TestAMappingOfAnotherUUIDIsNotAdopted: the name and the device are not enough. Only the
// UUID that a LUKS2 mapping of this volume's header has under this name makes a mapping the
// volume's own. A mapping over another device is still reported as that, whatever its UUID.
func TestAMappingOfAnotherUUIDIsNotAdopted(t *testing.T) {
	const (
		size    = int64(1) << 30
		noUUID  = "has no UUID"
		foreign = "not over this volume"
		other   = "left as it is"
	)
	name := ReplicatedMappingPrefix + "vg0.vol1"
	long := ReplicatedMappingPrefix + "vg0." + strings.Repeat("v", 100)
	unreadable := errors.New("header unreadable")

	cases := map[string]struct {
		volume    string // vol1 when empty
		uuid      string
		identity  string
		headerErr error
		want      string // in the error; empty for a mapping that is adopted
	}{
		"no UUID":                              {identity: "fd:7", want: noUUID},
		"no UUID, over another device":         {identity: "fd:8", want: foreign},
		"its own UUID, over another device":    {uuid: zeroMapping + name, identity: "fd:8", want: foreign},
		"its own UUID":                         {uuid: zeroMapping + name, identity: "fd:7"},
		"its own UUID, as the kernel cuts it":  {volume: long[len(ReplicatedMappingPrefix+"vg0."):], uuid: (zeroMapping + long)[:128], identity: "fd:7"},
		"its own UUID, one character short":    {uuid: (zeroMapping + name)[:len(zeroMapping+name)-1], identity: "fd:7", want: other},
		"a UUID of no form Close asks of":      {uuid: "somebody's", identity: "fd:7", want: other},
		"a mapping that is not LUKS2":          {uuid: "LVM-" + strings.Repeat("0", 64), identity: "fd:7", want: other},
		"a LUKS1 mapping":                      {uuid: "CRYPT-LUKS1-" + strings.Repeat("0", 32) + "-" + name, identity: "fd:7", want: other},
		"a LUKS2 mapping of another header":    {uuid: "CRYPT-LUKS2-" + strings.Repeat("1", 32) + "-" + name, identity: "fd:7", want: other},
		"a LUKS2 mapping made as another name": {uuid: zeroMapping + name + "0", identity: "fd:7", want: other},
		"a header that cannot be read":         {uuid: zeroMapping + name, identity: "fd:7", headerErr: unreadable, want: other},
	}
	for title, tc := range cases {
		t.Run(title, func(t *testing.T) {
			volume := tc.volume
			if volume == "" {
				volume = "vol1"
			}
			m := NewManager(scriptedBackend{
				info: MappingInfo{Backing: "/dev/drbd0", BackingID: "fd:7", UUID: tc.uuid,
					SizeBytes: size, BackingSizeBytes: size + HeaderBytes},
				exists: true, identity: tc.identity, offset: HeaderBytes, header: zeroHeader, headerErr: tc.headerErr,
			}, nil, ReplicatedMappingPrefix+"vg0.", "test")

			open, err := m.IsOpen(context.Background(), volume, "/dev/drbd0")
			checkAdoption(t, "IsOpen", err, m.MappingName(volume), tc.want)
			if want := tc.want == ""; open != want {
				t.Errorf("IsOpen = %v, want %v", open, want)
			}
			if tc.headerErr != nil && !errors.Is(err, tc.headerErr) {
				t.Errorf("IsOpen = %v, want it to wrap %v", err, tc.headerErr)
			}
			measured, err := m.MeasureMapping(context.Background(), volume, "/dev/drbd0")
			checkAdoption(t, "MeasureMapping", err, m.MappingName(volume), tc.want)
			if refused := measured == (MappingSize{}); refused != (tc.want != "") {
				t.Errorf("MeasureMapping = %+v, want a measurement only of a mapping that is adopted", measured)
			}
		})
	}
}

// TestTheHeaderIsReadOnlyForAMappingThatIsThere: without a mapping the answer is "not open",
// and it does not depend on a header that a volume need not have yet.
func TestTheHeaderIsReadOnlyForAMappingThatIsThere(t *testing.T) {
	m := NewManager(scriptedBackend{headerErr: errors.New("no header")}, nil, ReplicatedMappingPrefix+"vg0.", "test")
	if open, err := m.IsOpen(context.Background(), "vol1", "/dev/drbd0"); open || err != nil {
		t.Errorf("IsOpen = %v, %v, want not open and no error", open, err)
	}
}

// checkAdoption checks that err names the mapping and says want, or is nil when want is empty.
func checkAdoption(t *testing.T, call string, err error, mapping, want string) {
	t.Helper()
	switch {
	case want == "" && err != nil:
		t.Errorf("%s = %v, want the mapping adopted", call, err)
	case want != "" && (err == nil || !strings.Contains(err.Error(), want) || !strings.Contains(err.Error(), mapping)):
		t.Errorf("%s = %v, want an error that names %s and says %q", call, err, mapping, want)
	}
}
