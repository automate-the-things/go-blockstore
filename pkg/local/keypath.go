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
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/jeremyhahn/go-blockstore/internal/mountguard"
	"github.com/jeremyhahn/go-blockstore/internal/mountinfo"
	"github.com/jeremyhahn/go-blockstore/pkg/common"
)

// ErrKeyFileInsideVolume reports a LUKS key file that lives inside a path this
// provider hands to a workload.
//
// The whole point of the privilege-separated deployment is that ONLY THE MOUNT
// crosses the boundary and never the key. A shared volume is exactly where
// somebody would think to put a key file, and if they do it WORKS: the volume
// unlocks, nothing errors, and the credential is published to the container
// that was specifically designed never to see it. Nothing downstream can detect
// that, because from the workload's side it is an ordinary file in its own
// filesystem.
var ErrKeyFileInsideVolume = errors.New("the LUKS key file is inside a path handed to the workload")

// ErrKeyFileUnresolvable reports a key path that could not be resolved to a
// real location, so containment could not be established.
//
// It fails closed. A path this provider cannot resolve is one it cannot prove
// is outside the volume, and "could not check" must not read as "checked and
// fine" for a credential — that is the same substitution the mount-propagation
// guard refuses one layer up.
var ErrKeyFileUnresolvable = errors.New("the LUKS key file path could not be resolved, so it cannot be shown to be outside the volume")

// resolveKeyFile resolves symlinks in the key path, resolving a missing file against its deepest existing ancestor; see checkKeyFileAgainstMountedFilesystem.
func resolveKeyFile(path string) (string, error) {
	if path == "" {
		return "", nil
	}
	if !filepath.IsAbs(path) {
		return "", &KeyPathError{Path: path, Reason: strconv.Quote(path) + " is not absolute", Kind: ErrKeyFileUnresolvable}
	}
	// A path filepath.Clean would change is refused, since the kernel resolves "link/.." from the link's target.
	if filepath.Clean(path) != path {
		return "", &KeyPathError{
			Path: path,
			Reason: strconv.Quote(path) + ` is not a clean path; a key path must contain no "..", "//" or trailing separator, ` +
				"because those resolve differently through a symlink than they read",
			Kind: ErrKeyFileUnresolvable,
		}
	}

	// Resolve the deepest existing ancestor, then re-attach the missing components.
	missing := ""
	current := filepath.Clean(path)
	for {
		resolved, err := filepath.EvalSymlinks(current)
		if err == nil {
			return filepath.Join(resolved, missing), nil
		}
		if !os.IsNotExist(err) {
			return "", &KeyPathError{Path: path, Reason: "resolving " + strconv.Quote(path), Kind: ErrKeyFileUnresolvable, Err: err}
		}

		parent := filepath.Dir(current)
		if parent == current {
			// Reached the root without finding anything that exists, which
			// cannot happen on a running system and is not a case to guess at.
			return "", &KeyPathError{Path: path, Reason: "nothing along " + strconv.Quote(path) + " exists", Kind: ErrKeyFileUnresolvable}
		}
		missing = filepath.Join(filepath.Base(current), missing)
		current = parent
	}
}

// withinPath reports whether the resolved path lies at or under dir, by path components.
func withinPath(resolved, dir string) bool {
	if resolved == "" || dir == "" {
		return false
	}
	resolved, dir = filepath.Clean(resolved), filepath.Clean(dir)
	if resolved == dir {
		return true
	}
	return strings.HasPrefix(resolved, dir+string(filepath.Separator))
}

// requireRemovableMount refuses a key file with a mount table that can never give the ID needed to remove a refused mount.
func (p *Provider) requireRemovableMount() error {
	if p.keyFile == "" || p.mountGuard().CanReport() {
		return nil
	}
	return &KeyPathError{
		Path: p.keyFile,
		Reason: "the configured MountTable does not implement MountPropagationReader, so a mount refused because of " +
			SettingLUKSKeyFile + " " + strconv.Quote(p.keyFile) + " could not be removed",
		Kind: ErrKeyFileUnresolvable,
		Err:  mountguard.ErrNoMountID,
	}
}

// checkKeyFileOutside refuses a key file inside the resolved target; before a mount it can refuse but not approve.
func (p *Provider) checkKeyFileOutside(target, why string) error {
	if p.keyFile == "" {
		return nil
	}

	key, err := resolveKeyFile(p.keyFile)
	if err != nil {
		return err
	}
	resolvedTarget, err := resolveKeyFile(target)
	if err != nil {
		return &KeyPathError{Path: target, Reason: "resolving " + why + " " + strconv.Quote(target), Kind: ErrKeyFileUnresolvable, Err: err}
	}

	if withinPath(key, resolvedTarget) {
		return &KeyPathError{
			Path: p.keyFile,
			Reason: SettingLUKSKeyFile + " resolves to " + key + ", inside " + resolvedTarget + " (" + why + "); " +
				"the mount crosses the boundary and the key must not",
			Kind: common.ErrInvalidArgument,
			Err:  ErrKeyFileInsideVolume,
		}
	}
	return nil
}

// checkKeyFileOutsideOurVolumes refuses a key file inside any mounted volume of this group, using the caller's volume list; an unreadable mount table refuses.
func (p *Provider) checkKeyFileOutsideOurVolumes(ctx context.Context, lvs []lvInfo) error {
	if p.keyFile == "" {
		return nil
	}

	for i := range lvs {
		if lvs[i].isSnapshot() {
			continue
		}
		name := lvs[i].Name
		// Both devices: an encrypted volume is mounted from its plaintext mapping.
		for _, device := range []string{p.lvPath(name), p.cryptPath(name)} {
			mounts, err := p.mountpointsFor(ctx, device)
			if err != nil {
				// Only a missing device has no mounts; an absent mount table wraps the same error.
				if mountinfo.IsMissingDevice(err, device) {
					continue
				}
				return &KeyPathError{
					Path:   p.keyFile,
					Reason: "checking whether " + SettingLUKSKeyFile + " is inside " + strconv.Quote(name) + "'s mounts",
					Kind:   ErrKeyFileUnresolvable,
					Err:    err,
				}
			}

			for _, target := range mounts {
				if err := p.checkKeyFileOutside(target, "a path volume "+name+" is mounted at"); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

// checkKeyFileAgainstMountedFilesystem re-asks both containment questions after mount(2), and is the guard's authority; the caller unwinds a refused mount.
func (p *Provider) checkKeyFileAgainstMountedFilesystem(ctx context.Context, target string, lvs []lvInfo) error {
	if p.keyFile == "" {
		return nil
	}

	// Detached from the caller's context: checking and unwinding are completion work after mount(2).
	ctx, cancel := mountguard.UnwindContext(ctx)
	defer cancel()

	if err := p.checkKeyFileOutside(target, "the path this volume is now mounted on"); err != nil {
		return err
	}
	return p.checkKeyFileOutsideOurVolumes(ctx, lvs)
}

// newMountID returns the ID of the mount just made at target, on a context of its own so a caller who gave up can still have it removed.
func (p *Provider) newMountID(ctx context.Context, device, target string) (uint32, error) {
	ctx, cancel := mountguard.UnwindContext(ctx)
	defer cancel()

	return p.mountGuard().MountID(ctx, device, target)
}

// unwindKeyFileRefusal unmounts only the mount with the given ID and joins what kept it in place onto the finding; idErr is why there is no ID.
func (p *Provider) unwindKeyFileRefusal(ctx context.Context, device, target string, id uint32, idErr, finding error) error {
	left := p.mountGuard().Unwind(ctx, device, target, id, idErr, p.umount)
	if left == nil {
		return finding
	}
	// The mount table's own error does not say that the refused mount was left in place.
	if errors.Is(left, mountinfo.ErrNotVisibleThere) || errors.Is(left, mountinfo.ErrNotMounted) {
		left = errors.Join(mountguard.ErrTargetTakenOver, left)
	}
	return errors.Join(finding, left)
}
