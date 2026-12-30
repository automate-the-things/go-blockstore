package local_test

import (
	"context"
	"errors"
	"path/filepath"
	"testing"

	"github.com/jeremyhahn/go-blockstore/pkg/common"
	"github.com/jeremyhahn/go-blockstore/pkg/local"
)

// hostRecorder is a caller's own runner, mounter and mount table. It touches no host, and the table gives no mount IDs.
type hostRecorder struct {
	commands []string
	mounts   []string
}

var errNoHost = errors.New("this test has no host")

func (h *hostRecorder) Run(_ context.Context, _ []byte, name string, _ ...string) ([]byte, error) {
	h.commands = append(h.commands, name)
	return nil, errNoHost
}

func (h *hostRecorder) Mount(_ context.Context, _, target, _ string, _ uintptr, _ string) error {
	h.mounts = append(h.mounts, target)
	return nil
}

func (h *hostRecorder) Unmount(context.Context, string) error { return nil }

func (h *hostRecorder) MountPointsFor(context.Context, string) ([]string, error) { return nil, nil }

func (h *hostRecorder) VisibleMountPointsFor(context.Context, string) ([]string, error) {
	return nil, nil
}

// callerOptions are the options of a caller that replaces every seam it can name.
func callerOptions(t *testing.T, host *hostRecorder) local.Options {
	t.Helper()
	return local.Options{
		VolumeGroup: "vg0",
		NodeID:      "node-a",
		Runner:      host,
		Mounter:     host,
		MountTable:  host,
		LockDir:     t.TempDir(),
		// The LUKS implementation cannot be replaced from here, so its privileges would be checked.
		Preflight: local.PreflightOff,
	}
}

// TestACallersKeyFileIsCheckedWithTheirOwnMountTable: the check of the key file reaches a provider that New builds.
func TestACallersKeyFileIsCheckedWithTheirOwnMountTable(t *testing.T) {
	host := &hostRecorder{}
	if _, ok := any(host).(local.MountPropagationReader); ok {
		t.Fatal("the table gives mount IDs, so this test would prove nothing")
	}
	keyFile := filepath.Join(t.TempDir(), "volume.key")
	opts := callerOptions(t, host)
	opts.LUKSKeyFile = keyFile
	p, err := local.New(opts)
	if err != nil {
		t.Fatalf("New = %v, want nil", err)
	}

	err = p.Mount(context.Background(), "data", t.TempDir(), common.MountOptions{FSType: "ext4"})
	var refused *local.KeyPathError
	if !errors.As(err, &refused) || refused.Path != keyFile {
		t.Fatalf("Mount = %v, want a *KeyPathError for %s", err, keyFile)
	}
	if !errors.Is(err, local.ErrKeyFileUnresolvable) {
		t.Errorf("Mount = %v, want ErrKeyFileUnresolvable", err)
	}
	if len(host.mounts) != 0 {
		t.Errorf("mounted at %v, want nothing mounted", host.mounts)
	}
	if len(host.commands) != 0 {
		t.Errorf("Mount ran %v before the refusal, want nothing run", host.commands)
	}
}

// TestLUKSKeyFileBesideAKeyProviderIsRefused: nothing shows that the two name the same key, not even for the same path.
func TestLUKSKeyFileBesideAKeyProviderIsRefused(t *testing.T) {
	for name, encrypted := range map[string]bool{"encrypted": true, "not encrypted": false} {
		t.Run(name, func(t *testing.T) {
			keyFile := filepath.Join(t.TempDir(), "volume.key")
			opts := callerOptions(t, &hostRecorder{})
			opts.Encrypted = encrypted
			opts.LUKSKeyFile = keyFile
			opts.KeyProvider = local.FileKeyProvider(keyFile)

			p, err := local.New(opts)
			var argument *common.ArgumentError
			if !errors.As(err, &argument) || argument.Name != "LUKSKeyFile" {
				t.Fatalf("New = %v, want a *common.ArgumentError for LUKSKeyFile", err)
			}
			if !errors.Is(err, common.ErrInvalidArgument) {
				t.Errorf("New = %v, want ErrInvalidArgument", err)
			}
			if p != nil {
				t.Error("New returned a provider beside the error")
			}
		})
	}
}
