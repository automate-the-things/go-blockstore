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

package luks

import (
	"context"
	"crypto"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"github.com/jeremyhahn/go-enclave"
	"github.com/jeremyhahn/go-luks2/pkg/dmcrypt"
	"github.com/jeremyhahn/go-luks2/pkg/luks2"
	"golang.org/x/sys/unix"
)

// Native is the Backend the providers run on a real host: every
// operation is performed in this process by go-luks2 rather than by forking
// cryptsetup.
//
// It is Linux-only, and the build tag is not a formality. go-luks2 reaches the
// kernel through device-mapper ioctls (github.com/anatol/devmapper.go), which
// exist nowhere else, and it carries no build constraints of its own — importing
// it from a file with no tag would stop the packages importing it compiling for darwin and
// windows, which it does today. See native_other.go for what the other
// platforms get.
//
// It holds no state. Everything it needs is on the device or in the kernel, in
// keeping with the rest of the provider.
type Native struct{}

// errNilKey refuses a nil key enclave before go-luks2 sees it: go-enclave
// leaves a nil ByteAccess outside its contract.
var errNilKey = errors.New("luks: no key enclave was given")

// errIntegrity refuses a container whose data segment is authenticated by
// dm-integrity. Format never creates one, and its mapping is a stack of two
// devices whose capacity is not the device's size less the data offset. It is
// also a luks2.ErrUnsupported, as go-luks2's own refusals of a header are.
var errIntegrity = fmt.Errorf("the LUKS container uses dm-integrity, which this library does not support: %w",
	luks2.ErrUnsupported)

// lentKey is the caller's key as go-luks2 gets it, which is only ever through one:
// go-luks2 completes a *luks2.Error it returns with its own operation and path, in
// place, and one the key returned is the caller's. The caller can return it to
// another operation at this moment, or again once the path is a closed descriptor.
//
// Everything else is the caller's key itself. go-luks2 asks a key for its Backend
// and for WithBytes, and for no optional capability, which this would hide.
type lentKey struct{ enclave.ByteAccess }

// WithBytes gives go-luks2 a copy of a *luks2.Error to complete. Only the outermost
// error is ever completed, so any other is passed on, whatever it wraps.
func (k lentKey) WithBytes(fn func([]byte) error) error {
	err := k.ByteAccess.WithBytes(fn)
	original, ok := err.(*luks2.Error) //nolint:errorlint // see above
	if !ok || original == nil {
		return err
	}
	lent := *original
	lent.Err = &lentCauseError{original}
	return &lent
}

// lentCauseError is the cause of a copy of original: original's own cause, which also
// matches original itself, so that errors.Is finds it under the copy.
type lentCauseError struct{ original *luks2.Error }

func (e *lentCauseError) Error() string {
	if e.original.Err == nil {
		return "" // a *luks2.Error leaves an empty part out of its message
	}
	return e.original.Err.Error()
}

func (e *lentCauseError) Unwrap() error { return e.original.Err }

func (e *lentCauseError) Is(target error) bool {
	return target == error(e.original) //nolint:errorlint // errors.Is calls this for each error of the tree
}

// Ensure the backend satisfies the seam at compile time.
var _ Backend = Native{}

// sectorSize is the pinned encryption sector size.
const sectorSize = 512

// pbkdfIterTime is the wall-clock target go-luks2 calibrates PBKDF2 against.
const pbkdfIterTime = 2 * time.Second

// hashFunc is hashAlgo as go-luks2 v1 spells it, for both FormatParams.Hash and KDFParams.Hash.
const hashFunc = crypto.SHA512

// Format writes a LUKS2 header onto the device with every cryptographic
// parameter pinned. See Manager.Format for what each one is and why.
func (Native) Format(ctx context.Context, device string, key enclave.ByteAccess) error {
	if key == nil {
		return errNilKey
	}
	return withVolume(ctx, device, readWrite, func(v *luks2.Volume) error {
		return v.Format(ctx, lentKey{key}, luks2.FormatParams{
			Cipher:     cipher + "-" + cipherMode,
			KeySize:    keySizeBits,
			Hash:       hashFunc,
			SectorSize: sectorSize,
			// The keyslot area's own cipher and key: go-luks2's defaults for them are these
			// today, and stating them keeps the header so when the defaults change.
			KeyslotCipher:  cipher + "-" + cipherMode,
			KeyslotKeySize: keySizeBits,
			KDF: luks2.KDFParams{
				Type:     luks2.KDFType(pbkdf),
				Hash:     hashFunc,
				IterTime: pbkdfIterTime,
			},
		})
	})
}

// withVolume pins the device, opened for mode, for one operation and releases the pin when it
// returns or panics. A failure to release is reported alongside the operation's
// own error rather than instead of it.
func withVolume(ctx context.Context, device string, mode access, op func(v *luks2.Volume) error) error {
	return withVolumeClosedBy(ctx, device, mode, (*luks2.Volume).Close, op)
}

// withVolumeClosedBy is withVolume with the volume's close given.
func withVolumeClosedBy(ctx context.Context, device string, mode access, closeVolume func(*luks2.Volume) error, op func(v *luks2.Volume) error) (err error) {
	v, err := luks2.Open(ctx, device, mode.options()...)
	if err != nil {
		return err
	}
	defer func() {
		if closeErr := closeVolume(v); closeErr != nil {
			err = errors.Join(err, closeErr)
		}
	}()
	return op(v)
}

// Open unlocks the container and creates its plaintext mapping.
//
// The mapping's length is not passed in and is not this package's to choose:
// the data segment a Format here writes is "dynamic", so go-luks2 sizes the
// mapping from the backing device at the moment it opens it. That is what makes
// growing a container a matter of growing the logical volume and re-opening —
// see each provider's resize path.
//
// Nil means the mapping exists, even when giving up the header's lock or closing
// the container failed afterwards. That holds for this method alone: Manager.Open
// also releases the key it was given, and fails when that does, with the mapping
// live (#133).
//
// An error that matches dmcrypt.ErrStillLive means that a mapping may be left, with the
// volume's plaintext. go-luks2 returns it when it could not remove the target of a failed
// activation, or not look at it. But it looks only under name, and takes a name that is
// gone for a success, so a target that somebody renamed in the meantime stays. This
// package asks device-mapper for that one by its UUID, and reports it, or that there was
// no answer, alongside the activation's own error. A target that never got a table is
// reported too: it carries no plaintext, but it keeps its UUID from the next Open. This
// package removes nothing: the error names the device. It asks before the activation as
// well. A target that has the UUID then is refused with dmcrypt.ErrActive, as the
// activation would refuse it, and without an answer it activates nothing and returns why.
//
// The device that such an error names can be another caller's healthy mapping: another
// Open of the same container and name can succeed between the look before this activation
// and the one after its failure. So it must not be closed on this error alone. A failure
// that is known to have come before this call could make a target is returned as it is
// (madeNothing): dmcrypt.ErrActive, a context that was done before the activation, and a
// header that go-luks2 could not read for it. Of its other failures go-luks2 does not say
// whether it had made its target.
func (Native) Open(ctx context.Context, device, name string, key enclave.ByteAccess) error {
	return openMapping(ctx, device, name, key, openSteps{
		activate:    dmcrypt.Activate,
		closeVolume: (*luks2.Volume).Close,
		release:     (*containerLock).release,
		status:      liveStatus,
	})
}

// openSteps are the steps of Open that need device-mapper, or that cannot be
// made to fail from outside. They are a parameter so tests can supply their own. status is nil, without an error,
// when device-mapper has no target with the UUID.
type openSteps struct {
	activate    func(ctx context.Context, v *luks2.Volume, volumeKey *luks2.Key, name string) (*dmcrypt.Mapping, error)
	closeVolume func(v *luks2.Volume) error
	release     func(l *containerLock) error
	status      func(uuid string) (*unix.DmIoctl, error)
}

// openMapping is Open with its steps given.
func openMapping(ctx context.Context, device, name string, key enclave.ByteAccess, steps openSteps) error {
	if key == nil {
		return errNilKey
	}
	mapped := false
	err := withLockedVolume(ctx, device, readWrite, steps.closeVolume, steps.release, func(v *luks2.Volume) error {
		volumeKey, err := v.Unlock(ctx, lentKey{key})
		if err != nil {
			return err
		}
		defer volumeKey.Destroy()

		header, err := v.Header(ctx)
		if err != nil {
			return err
		}
		if invalid := dmcrypt.ValidateName(name); invalid != nil {
			// The activation's first check; the look below would run before it.
			var refusal *dmcrypt.Error
			if errors.As(invalid, &refusal) {
				refusal.Op = "Activate"
			}
			return invalid
		}
		uuid := mappingUUID(header.UUID(), name)
		there, err := steps.status(uuid)
		if err != nil {
			// The activation needs the same answers, and has made nothing yet. Its own look
			// fails like this, with EPERM and EACCES of the kind dmcrypt.ErrPermissionDenied.
			kind := luks2.ErrIO
			if errors.Is(err, os.ErrPermission) {
				kind = dmcrypt.ErrPermissionDenied
			}
			return &dmcrypt.Error{Op: "Activate", Kind: kind, Detail: "inspect the device-mapper target with the UUID " + uuid, Err: err}
		}
		if there != nil {
			// The activation would refuse it too, by the kernel's EBUSY at the latest. Refused
			// here, nothing with the UUID was there before any activation that runs, so what
			// has it after one that fails was left by that one, or made by another meanwhile.
			return &dmcrypt.Error{Op: "Activate", Kind: dmcrypt.ErrActive,
				Detail: fmt.Sprintf("the device-mapper UUID %q is already in use, by %s", uuid, describe(there))}
		}
		if done := ctx.Err(); done != nil {
			// The activation's first check too, but its error does not tell this check from
			// a later one.
			return &dmcrypt.Error{Op: "Activate", Kind: done}
		}
		if _, err := steps.activate(ctx, v, volumeKey, name); err != nil {
			if madeNothing(err) {
				// What is there is healthy, or was left before: two opens can hold the
				// header's shared lock at once.
				return err
			}
			if left := leftByActivation(steps, uuid); left != nil {
				return errors.Join(err, left)
			}
			return err
		}
		mapped = true
		return nil
	})
	if mapped {
		// err can only be from the release or the volume's close. Closing a
		// descriptor frees it, and its flock, even when close reports an error,
		// so nothing is left but perhaps an empty lock file, which excludes
		// nobody. A caller told of a failure would leave the mapping live.
		return nil
	}
	return err
}

// madeNothing reports whether err, which dmcrypt.Activate returned, shows that the
// activation failed before it could create a target.
//
//   - dmcrypt.ErrActive: the name or the UUID was in use. go-luks2 says so of its look
//     before the creation and of the creation itself, and of nothing later.
//   - An Op of Volume.Header or Volume.Target: the entry point that failed. The activation
//     calls these two for the UUID and the table of its target, so before it creates it,
//     and uses the volume for nothing later. Op must be that of err itself: once there is a
//     target, what fails comes joined with the result of the rollback.
//
// Every other failure is of the activation's own steps, before the creation or after it,
// and go-luks2 does not say which.
func madeNothing(err error) bool {
	if errors.Is(err, dmcrypt.ErrActive) {
		return true
	}
	failure, ok := err.(*luks2.Error) //nolint:errorlint // err itself, see above
	return ok && (failure.Op == "Volume.Header" || failure.Op == "Volume.Target")
}

// leftByActivation returns an error matching dmcrypt.ErrStillLive unless device-mapper
// says that a failed activation left no target with the UUID it gives its own. openMapping
// activates only when no target had the UUID just before, so one that has it now came
// after that look.
//
// The header's lock is held from before the first look until after the second. It is a
// shared one: it keeps the header, and so the UUID, from being rewritten, by programs
// that take it. It does not exclude another activation of the same container, nor the
// removal or a rename of any target. A target that another activation made in between is
// reported as well, as nothing tells it from this one's: it can be another caller's healthy
// mapping, so the error says that it must not be closed on this alone.
func leftByActivation(steps openSteps, uuid string) error {
	left, err := steps.status(uuid)
	switch {
	case err != nil:
		return fmt.Errorf("%w: whether there is a device-mapper device with the UUID %q is not known, and one that is there %s: %w",
			dmcrypt.ErrStillLive, uuid, mayBeAnothers, err)
	case left == nil:
		return nil
	}
	return fmt.Errorf("%w: the device-mapper device %s, with the UUID %q, which was not there before; it %s",
		dmcrypt.ErrStillLive, describe(left), uuid, mayBeAnothers)
}

// mayBeAnothers says of a device what leftByActivation cannot rule out.
const mayBeAnothers = "can be another caller's mapping, opened at the same time, and must not be closed on this error alone"

// describe names a target for an operator.
func describe(target *unix.DmIoctl) string {
	return fmt.Sprintf("dm-%d (%s), called %q", unix.Minor(target.Dev), deviceNumber(target.Dev), unix.ByteSliceToString(target.Name[:]))
}

// mapperControl is the file that takes device-mapper's requests.
const mapperControl = "/dev/mapper/control"

// liveStatus is targetStatus of this host's device-mapper.
func liveStatus(uuid string) (*unix.DmIoctl, error) { return targetStatus(mapperControl, uuid) }

// targetStatus asks device-mapper, through the file control, for the target whose UUID is
// uuid. It returns nil only when the kernel answered that there is none. It opens control
// only for reading, as go-luks2's own requests do (the pinned devmapper.go uses os.Open): a
// status writes nothing, and a host that allows only that must not fail here.
func targetStatus(control, uuid string) (*unix.DmIoctl, error) {
	// #nosec G304 -- mapperControl, or a test's own file.
	file, err := os.Open(control)
	if err != nil {
		return nil, fmt.Errorf("opening device-mapper's control device: %w", err)
	}
	defer func() { _ = file.Close() }()
	for {
		status, errno := targetIoctl(file, unix.DM_DEV_STATUS, uuid)
		switch errno {
		case 0:
			return &status, nil
		case unix.ENXIO:
			return nil, nil
		case unix.EINTR:
		default:
			return nil, fmt.Errorf("asking device-mapper for a target by its UUID: %w", errno)
		}
	}
}

// targetIoctl makes one device-mapper request about the target whose UUID is uuid.
func targetIoctl(control *os.File, request uintptr, uuid string) (unix.DmIoctl, unix.Errno) {
	argument := targetRequest(uuid)
	if request == unix.DM_DEV_REMOVE {
		argument.Event_nr = udevPrimarySource
	}
	errno := sendTargetRequest(control, request, &argument)
	return argument, errno
}

// udevPrimarySource is DM_UDEV_PRIMARY_SOURCE_FLAG where a request carries it; udev's rules
// ignore the event of a request without it.
const udevPrimarySource = 0x40 << 16

// targetRequest is the argument of a request about the target whose UUID is uuid. It gives
// no name: the kernel refuses a request that has both.
func targetRequest(uuid string) unix.DmIoctl {
	argument := unix.DmIoctl{
		Version:   [3]uint32{4, 0, 0},
		Data_size: unix.SizeofDmIoctl,
	}
	copy(argument.Uuid[:len(argument.Uuid)-1], uuid)
	return argument
}

// sendTargetRequest makes one device-mapper request. The kernel reads and writes the
// argument.Data_size bytes that start at argument.
func sendTargetRequest(control *os.File, request uintptr, argument *unix.DmIoctl) unix.Errno {
	_, _, errno := unix.Syscall(unix.SYS_IOCTL, control.Fd(), request,
		uintptr(unsafe.Pointer(argument))) // #nosec G103 -- the ioctl's own argument
	return errno
}

// withCheckedVolume runs op on a container whose header has passed
// refuseIntegrity, and keeps that header from being rewritten until op has
// returned: go-luks2 reads it again for every call op makes.
func withCheckedVolume(ctx context.Context, device string, mode access, op func(v *luks2.Volume) error) error {
	return withLockedVolume(ctx, device, mode, (*luks2.Volume).Close, (*containerLock).release, op)
}

// withLockedVolume is withCheckedVolume with the volume's close and the lock's release given. The lock
// is released and the volume closed even when op panics, as it does when the
// caller's key does; the panic goes on to the caller.
func withLockedVolume(ctx context.Context, device string, mode access, closeVolume func(*luks2.Volume) error, release func(*containerLock) error, op func(v *luks2.Volume) error) (err error) {
	lock, err := lockContainer(ctx, device, mode, cryptsetupLockDir, lockWait, release)
	if err != nil {
		return err
	}
	defer func() {
		if releaseErr := release(lock); releaseErr != nil {
			err = errors.Join(err, fmt.Errorf("unlocking the header of %s: %w", device, releaseErr))
		}
	}()

	err = withVolumeClosedBy(ctx, lock.path(), mode, closeVolume, func(v *luks2.Volume) error {
		if refusal := refuseIntegrity(ctx, v); refusal != nil {
			return refusal
		}
		return op(v)
	})
	if err != nil {
		err = fmt.Errorf("%s: %w", device, newRenamer(lock.path(), device).rename(err))
	}
	return err
}

// deviceError stands for original, an error that names the descriptor go-luks2 was
// given, and names the caller's device instead, as far as this: its message does,
// and so does every error that errors.As finds in it of a type translate knows, the
// types of go-luks2 and of package os that carry a path or a cause. An error of any
// other type, such as a *url.Error around an *os.PathError, is given back as its
// owner made it, with its fields unchanged, and so naming the descriptor where it
// did; what it wraps is reached through Unwrap as well, translated. original can
// belong to someone else, such as the key it came from, who may be returning it to
// another operation at this moment: it is read and never written.
type deviceError struct {
	original error
	// renamed is a copy of original with the device's path in its fields when it is
	// of a type translate knows, and otherwise original itself.
	renamed error
	// wrapped are the errors under renamed, each translated too. Under an error of a
	// type translate does not know, they are what its Unwrap gives, translated, and
	// not what its own fields hold.
	wrapped []error
	message string
}

func (e *deviceError) Error() string { return e.message }

func (e *deviceError) Unwrap() []error { return e.wrapped }

// Is matches what errors.Is matches on original itself, and the copy of it that As gives.
func (e *deviceError) Is(target error) bool {
	if reflect.TypeOf(target).Comparable() && (e.original == target || e.renamed == target) { //nolint:errorlint // errors.Is calls this for each error of the tree
		return true
	}
	matcher, ok := e.original.(interface{ Is(target error) bool }) //nolint:errorlint // see above
	return ok && matcher.Is(target)
}

// As finds what errors.As finds on original itself, and gives the copy of it, or
// original itself when translate does not know its type.
func (e *deviceError) As(target any) bool {
	wanted := reflect.ValueOf(target).Elem()
	if renamed := reflect.ValueOf(e.renamed); renamed.Type().AssignableTo(wanted.Type()) {
		wanted.Set(renamed)
		return true
	}
	converter, ok := e.renamed.(interface{ As(target any) bool }) //nolint:errorlint // errors.As calls this for each error of the tree
	return ok && converter.As(target)
}

// renamer translates errors from the path of a descriptor, which is closed by the
// time a caller reads them, to the path of the caller's device.
type renamer struct {
	descriptor, device string
	pattern            *regexp.Regexp
}

func newRenamer(descriptor, device string) renamer {
	// The boundary keeps descriptor 7 from matching in descriptor 71.
	return renamer{descriptor, device, regexp.MustCompile(regexp.QuoteMeta(descriptor) + `\b`)}
}

// text returns text with the device wherever it names the descriptor.
func (r renamer) text(text string) string {
	return r.pattern.ReplaceAllLiteralString(text, r.device)
}

// path returns the device for the descriptor, and any other path unchanged.
func (r renamer) path(path string) string {
	if path == r.descriptor {
		return r.device
	}
	return path
}

// rename returns err under the device's path: err itself when nothing in it names
// the descriptor, and otherwise a *deviceError, which says how far that goes.
func (r renamer) rename(err error) error {
	_, renamed := r.translate(err)
	return renamed
}

// translate is rename, and reports whether the result is another error than err.
func (r renamer) translate(err error) (bool, error) {
	if err == nil {
		return false, nil
	}
	t := &deviceError{original: err, renamed: err, message: r.text(err.Error())}
	changed := t.message != err.Error()
	path := func(field *string) {
		was := *field
		*field = r.path(was)
		changed = changed || *field != was
	}
	cause := func(field *error) {
		isNew, renamed := r.translate(*field)
		*field = renamed
		changed = changed || isNew
	}

	// Every field written below is a copy's.
	copied := true
	switch e := err.(type) { //nolint:errorlint // every error in the tree is visited
	case *luks2.Error:
		c := *e
		path(&c.Path)
		c.Detail = r.text(c.Detail)
		cause(&c.Err)
		t.renamed = &c
	case *luks2.FIPSImportRequiredError:
		c := *e
		path(&c.Device)
		t.renamed = &c
	case *luks2.FIPSMigrationError:
		c := *e
		path(&c.Device)
		c.State = r.text(c.State)
		cause(&c.Err)
		t.renamed = &c
	case *luks2.LockTimeoutError:
		c := *e
		path(&c.Path)
		cause(&c.Err)
		t.renamed = &c
	case *luks2.KDFCalibrationError:
		c := *e
		cause(&c.Err)
		t.renamed = &c
	case *luks2.OrphanedKeyslotError:
		c := *e
		cause(&c.Err)
		cause(&c.Cause)
		t.renamed = &c
	case *dmcrypt.KeyringError:
		c := *e
		cause(&c.Err)
		t.renamed = &c
	case *os.PathError:
		c := *e
		path(&c.Path)
		cause(&c.Err)
		t.renamed = &c
	case *os.LinkError:
		c := *e
		path(&c.Old)
		path(&c.New)
		cause(&c.Err)
		t.renamed = &c
	case *os.SyscallError:
		c := *e
		cause(&c.Err)
		t.renamed = &c
	default:
		copied = false
	}

	switch e := t.renamed.(type) { //nolint:errorlint // this is the walk itself
	case interface{ Unwrap() error }:
		t.wrapped = []error{e.Unwrap()}
	case interface{ Unwrap() []error }:
		t.wrapped = slices.Clone(e.Unwrap()) // it can be the error's own slice
	}
	if !copied { // or what it wraps has been translated above
		for i := range t.wrapped {
			cause(&t.wrapped[i])
		}
	}
	if !changed {
		return false, err
	}
	return true, t
}

// refuseIntegrity returns errIntegrity when any segment of the volume's header
// declares dm-integrity. It reads the header's JSON because luks2.Segment does
// not carry the integrity member, and luks2.Target, which does, needs an
// unlocked key. It decodes into maps because LUKS2 names are case-sensitive and
// Go's matching of struct fields is not.
func refuseIntegrity(ctx context.Context, v *luks2.Volume) error {
	header, err := v.Header(ctx)
	if err != nil {
		return err
	}
	raw, err := header.MarshalJSON()
	if err != nil {
		return fmt.Errorf("reading the LUKS header's segments: %w", err)
	}
	var metadata map[string]json.RawMessage
	if err := json.Unmarshal(raw, &metadata); err != nil {
		return fmt.Errorf("reading the LUKS header's segments: %w", err)
	}
	var segments map[string]map[string]json.RawMessage
	if err := json.Unmarshal(metadata["segments"], &segments); err != nil {
		return fmt.Errorf("reading the LUKS header's segments: %w", err)
	}
	for id, segment := range segments {
		if _, ok := segment["integrity"]; ok {
			return fmt.Errorf("segment %s: %w", id, errIntegrity)
		}
	}
	return nil
}

// Close removes the plaintext mapping.
//
// After it has removed a mapping, go-luks2 looks for the dm-integrity device beneath
// it, for every mapping, and returns dmcrypt.ErrStillLive when that lookup fails. This
// package opens no container with integrity, and a caller told of a failure would keep
// the volume attached although its plaintext is gone. So that one error is dropped, but
// only when sysfs proved before the removal that the mapping had no such device beneath
// it, and when after it device-mapper has neither the mapping nor such a device under its
// own name, and sysfs shows none under another.
//
// go-luks2 finds the mapping by its name each time it looks. When the name is gone, or is
// another mapping's, on a later look, it takes that for a success, though somebody can have
// renamed the mapping. So after a success, and after dmcrypt.ErrNotActive, this package
// asks device-mapper for the UUID of the device it found under name at first, and returns
// an error matching dmcrypt.ErrStillLive when something has it, or when there is no answer.
// It asks the same for the UUID that go-luks2 gives the mapping's integrity layer: go-luks2
// looks for that layer only under its usual name, so it leaves one that was renamed, or
// whose mapping was, and returns nil, while the layer still holds the device beneath.
// This package makes no mapping without a UUID, and such a one could not be asked for, so
// Close refuses it after the first look, with an error of the kind luks2.ErrInvalidArgument
// that matches neither dmcrypt.ErrNotActive nor dmcrypt.ErrStillLive, and leaves it. The
// first look is tried again while the mapping is busy, for as long as go-luks2 tries its
// own. When it finds nothing, or fails, Close removes nothing and returns that look's
// error: one that matches dmcrypt.ErrNotActive when there is no mapping called name.
//
// The removal itself is by name too, in go-luks2. So when another mapping takes the name
// between go-luks2's look and that removal, that other mapping is the one removed.
//
// Every other error is returned as it is.
func (Native) Close(ctx context.Context, name string) error {
	return closeMapping(ctx, name, closeSteps{
		lookup:     dmcrypt.Lookup,
		deactivate: dmcrypt.Deactivate,
		status:     liveStatus,
		sysfs:      sysfsRoot,
		busy:       3 * time.Second, // as long as dmcrypt.Deactivate waits
	})
}

// closeSteps are the parts of Close that need device-mapper, and the root of the
// sysfs that describes it. They are a parameter so tests can supply their own. status is
// as in openSteps.
type closeSteps struct {
	lookup     func(ctx context.Context, name string) (*dmcrypt.Mapping, error)
	deactivate func(ctx context.Context, name string) error
	status     func(uuid string) (*unix.DmIoctl, error)
	sysfs      string
	// busy is how long the first lookup is tried again while the mapping is held.
	busy time.Duration
}

// closeMapping is Close with its steps given.
func closeMapping(ctx context.Context, name string, steps closeSteps) error {
	target, err := lookupWhileBusy(ctx, name, steps)
	if err != nil {
		return err // there is nothing to ask for afterwards, so nothing is removed
	}
	if target.UUID == "" {
		// Nothing could show afterwards that it is gone: device-mapper finds nothing by an
		// empty UUID.
		return &dmcrypt.Error{Op: "Deactivate", Kind: luks2.ErrInvalidArgument,
			Detail: fmt.Sprintf("the mapping %q has no UUID, so it is not one of this library's and was left as it is", name)}
	}
	plain := isPlain(steps.sysfs, target)
	err = steps.deactivate(ctx, name)
	if err == nil || errors.Is(err, dmcrypt.ErrNotActive) {
		if live := stillLive(steps, target); live != nil {
			return live
		}
	}
	if plain && onlyLayerUnknown(err) && nothingLeft(ctx, steps, name, target) {
		return nil
	}
	return err
}

// lookupWhileBusy is the lookup, tried again while the mapping is held, as
// dmcrypt.Deactivate tries its own before it removes anything. It stops when ctx ends,
// and returns the last lookup's error when the time is up.
func lookupWhileBusy(ctx context.Context, name string, steps closeSteps) (*dmcrypt.Mapping, error) {
	deadline := time.Now().Add(steps.busy)
	for delay := 20 * time.Millisecond; ; delay *= 2 {
		target, err := steps.lookup(ctx, name)
		remaining := time.Until(deadline)
		if !errors.Is(err, unix.EBUSY) || remaining <= 0 {
			return target, err
		}
		select {
		case <-ctx.Done():
			return nil, errors.Join(err, ctx.Err())
		case <-time.After(min(delay, remaining)):
		}
	}
}

// stillLive returns an error matching dmcrypt.ErrStillLive unless device-mapper answers
// that nothing has the UUID of target, as it was looked up before a close, nor the UUID of
// its integrity layer. It does not ask sysfs: a container can hide single devices there.
// What has the UUID can also be a new mapping of the same container under the same name:
// the plaintext is live then too. go-luks2 removes the layer only under the name
// <name>_dif and takes that name's absence for no layer, so a layer renamed since, or one
// under a mapping renamed since, is left while its close returns nil; it still holds the
// device beneath, and only its UUID finds it.
func stillLive(steps closeSteps, target *dmcrypt.Mapping) error {
	left, err := steps.status(target.UUID)
	switch {
	case err != nil:
		return fmt.Errorf("%w: whether the device-mapper device %s with the UUID %q is still there is not known: %w",
			dmcrypt.ErrStillLive, deviceNumber(unix.Mkdev(target.Major, target.Minor)), target.UUID, err)
	case left != nil:
		return fmt.Errorf("%w: the device-mapper device %s, with the UUID %q, is still there",
			dmcrypt.ErrStillLive, describe(left), target.UUID)
	}
	layer := layerUUIDOf(target.UUID)
	if layer == "" {
		return nil
	}
	left, err = steps.status(layer)
	switch {
	case err != nil:
		return fmt.Errorf("%w: whether the integrity layer of the device-mapper device %s, with the UUID %q, is still there is not known: %w",
			dmcrypt.ErrStillLive, deviceNumber(unix.Mkdev(target.Major, target.Minor)), layer, err)
	case left != nil:
		return fmt.Errorf("%w: the integrity layer of the device-mapper device %s, %s with the UUID %q, is still there and holds the device beneath",
			dmcrypt.ErrStillLive, deviceNumber(unix.Mkdev(target.Major, target.Minor)), describe(left), layer)
	}
	return nil
}

// layerUUIDOf is the UUID that go-luks2, as cryptsetup, gives the integrity layer of the
// LUKS2 mapping whose UUID is uuid: both are made of the header's UUID and the name at the
// activation, and cut to what the kernel stores, so the one follows from the other however
// either device is called now. It is "" for a UUID that is not a LUKS2 mapping's.
func layerUUIDOf(uuid string) string {
	rest, ok := strings.CutPrefix(uuid, luks2UUIDPrefix)
	if !ok {
		return ""
	}
	layer := layerUUIDPrefix + rest + layerNameSuffix
	return layer[:min(len(layer), longestDMUUID)]
}

// deviceNumber returns a device's number as sysfs writes it.
func deviceNumber(dev uint64) string {
	return fmt.Sprintf("%d:%d", unix.Major(dev), unix.Minor(dev))
}

// The device-mapper UUIDs of cryptsetup's targets, which go-luks2 gives its own, and
// the suffix of the name of an integrity layer.
const (
	cryptUUIDPrefix  = "CRYPT-"
	luks2UUIDPrefix  = cryptUUIDPrefix + "LUKS2-"
	layerUUIDPrefix  = cryptUUIDPrefix + "SUBDEV-"
	layerNameSuffix  = "_dif"
	longestDMUUID    = 128 // the kernel's DM_UUID_LEN without its NUL
	dmKernelNameHead = "dm-"
)

// mappingUUID returns the UUID go-luks2, like cryptsetup, gives the mapping called name of
// the container whose header has the UUID header, cut to what the kernel stores.
func mappingUUID(header, name string) string {
	uuid := luks2UUIDPrefix + strings.ReplaceAll(header, "-", "") + "-" + name
	return uuid[:min(len(uuid), longestDMUUID)]
}

// onlyLayerUnknown reports whether err is what go-luks2 returns when it has removed the
// mapping and then failed to look for, or to remove, its integrity layer. It returns
// this kind of error from a close in no other case. Only err itself counts: joined to
// another error or beneath one, something else went wrong too.
func onlyLayerUnknown(err error) bool {
	failure, ok := err.(*dmcrypt.Error)                                 //nolint:errorlint // see above
	return ok && failure != nil && failure.Kind == dmcrypt.ErrStillLive //nolint:errorlint // see above
}

// isPlain reports whether target is a LUKS2 mapping and sysfs proves that it is
// stacked on one device which is no integrity layer. Any other target
// of cryptsetup's beneath it counts as one: an integrity layer is told by its UUID, as
// its name can have been changed. It reads the target and what is beneath it, and no
// other device: a host can have many.
func isPlain(sysfs string, target *dmcrypt.Mapping) bool {
	if !strings.HasPrefix(target.UUID, luks2UUIDPrefix) {
		return false
	}
	number := deviceNumber(unix.Mkdev(target.Major, target.Minor))
	dir := filepath.Join(sysfs, "dev", "block", number)
	device, err := readDMDevice(dir)
	if err != nil || device.number != number || device.uuid != target.UUID {
		return false // this sysfs does not describe the mapping, so its silence afterwards proves nothing
	}

	slaves := filepath.Join(dir, "slaves")
	beneath, err := os.ReadDir(slaves)
	if err != nil || len(beneath) != 1 {
		return false
	}
	kname := beneath[0].Name()
	slave := filepath.Join(slaves, kname) // a link to the device's directory
	if !strings.HasPrefix(kname, dmKernelNameHead) {
		_, err = os.Stat(slave)
		return err == nil
	}
	below, err := readDMDevice(slave)
	return err == nil && below.uuid != "" && !strings.HasPrefix(below.uuid, cryptUUIDPrefix)
}

// nothingLeft reports whether nothing has the UUID of target, the mapping that was called
// name, and nothing is an integrity layer of a mapping of that name. The layer can be of
// another container: a mapping that took the name just before the removal is the one that
// was removed. Device-mapper answers for the UUID and for the layer's name. Only sysfs
// tells of a layer that was renamed, so one that is hidden there as well is not found.
func nothingLeft(ctx context.Context, steps closeSteps, name string, target *dmcrypt.Mapping) bool {
	if stillLive(steps, target) != nil {
		return false
	}
	layer := name + layerNameSuffix
	if dmcrypt.ValidateName(layer) == nil { // or it is too long for any target to have
		if _, err := steps.lookup(ctx, layer); !errors.Is(err, dmcrypt.ErrNotActive) {
			return false
		}
	}
	devices, err := dmDevices(steps.sysfs)
	return err == nil && !slices.ContainsFunc(devices, func(d dmDevice) bool {
		return d.name == layer || isLayerUUID(d.uuid, name)
	})
}

// isLayerUUID reports whether uuid is that of an integrity layer made for a mapping
// called name, CRYPT-SUBDEV-<container>-<name>_dif, cut to what the kernel stores.
func isLayerUUID(uuid, name string) bool {
	rest, ok := strings.CutPrefix(uuid, layerUUIDPrefix)
	if !ok {
		return false
	}
	_, layer, _ := strings.Cut(rest, "-")
	return layer == name+layerNameSuffix ||
		len(uuid) == longestDMUUID && strings.HasPrefix(name+layerNameSuffix, layer)
}

// dmDevice is a device-mapper device as sysfs describes it.
type dmDevice struct {
	number string // <major>:<minor>
	name   string
	uuid   string // empty if it was made without one
}

// readDMDevice reads the device-mapper device whose directory in sysfs is dir, or a link
// to that.
func readDMDevice(dir string) (dmDevice, error) {
	device := dmDevice{}
	// Not in the return statement: whether device is copied before these calls fill it or
	// after them is not specified there.
	err := errors.Join(
		readAttribute(filepath.Join(dir, "dev"), &device.number),
		readAttribute(filepath.Join(dir, "dm", "name"), &device.name),
		readAttribute(filepath.Join(dir, "dm", "uuid"), &device.uuid),
	)
	return device, err
}

// dmDevices returns every device-mapper device in sysfs. A target that never got a table
// can be missing there, although device-mapper has it and its UUID is taken; it carries no
// data. So can one that a container hides. A device that disappears during the reading is left out; one that is there and
// cannot be read is an error.
func dmDevices(sysfs string) ([]dmDevice, error) {
	class := filepath.Join(sysfs, "class", "block")
	entries, err := os.ReadDir(class)
	if err != nil {
		return nil, err
	}
	var devices []dmDevice
	for _, entry := range entries {
		dir := filepath.Join(class, entry.Name())
		if !strings.HasPrefix(entry.Name(), dmKernelNameHead) {
			continue
		}
		device, err := readDMDevice(dir)
		if err == nil {
			devices = append(devices, device)
			continue
		}
		if _, statErr := os.Stat(dir); !errors.Is(statErr, os.ErrNotExist) {
			return nil, err
		}
	}
	return devices, nil
}

// readAttribute reads a sysfs file of one line into value.
func readAttribute(path string, value *string) error {
	// #nosec G304 -- the path is built from a sysfs root this package owns and names
	// the kernel gave; nothing a caller supplies reaches it.
	raw, err := os.ReadFile(path)
	*value = strings.TrimSuffix(string(raw), "\n")
	return err
}

// TestKey checks a passphrase against the container's keyslots without
// unlocking it: go-luks2 derives the key and verifies it against the header's
// digest, and no device-mapper mapping is created. So a restore can establish
// that the volume it is about to produce will be openable before it creates
// anything, rather than after it has copied the image.
func (Native) TestKey(ctx context.Context, device string, key enclave.ByteAccess) error {
	if key == nil {
		return errNilKey
	}
	return withCheckedVolume(ctx, device, readOnly, func(v *luks2.Volume) error {
		volumeKey, err := v.Unlock(ctx, lentKey{key})
		if err != nil {
			return err
		}
		volumeKey.Destroy()
		return nil
	})
}

// DataOffset reports where a container's data starts — the space its header
// occupies, and so the difference between the logical volume's size and the
// usable capacity of the mapping over it.
//
// It is read from the header rather than assumed to be HeaderBytes because
// not every container handled here was formatted here. A
// volume restored from an encrypted snapshot carries its SOURCE's header
// verbatim, and that source may have been made by an older version of this
// package or by an operator's own cryptsetup with different parameters.
// Assuming the constant there would misreport such a volume's capacity by
// however much the two headers differ.
//
// No passphrase is involved: the segment table is unencrypted metadata, and
// go-luks2 reads it with an ordinary open(2). The device does have to exist —
// an inactive logical volume has no device node at all.
//
// A container with anything other than exactly one data segment is refused
// rather than guessed at. More than one means a reencryption is in progress,
// and picking a segment out of that state would produce a capacity that is true
// of neither the old layout nor the new one.
func (Native) DataOffset(ctx context.Context, device string) (int64, error) {
	var offset int64
	err := withVolume(ctx, device, readOnly, func(v *luks2.Volume) error {
		header, err := v.Header(ctx)
		if err != nil {
			return err
		}
		segments := header.Segments()
		if len(segments) != 1 {
			return fmt.Errorf("the LUKS header reports %d data segments, not one; "+
				"a container mid-reencryption has no single usable capacity", len(segments))
		}

		// LUKS2 renders the offset as a decimal string.
		offset = segments[0].Offset
		if offset <= 0 {
			return fmt.Errorf("the LUKS header reports data offset %d, which leaves no room for a header", offset)
		}
		return nil
	})
	if err != nil {
		return 0, err
	}
	return offset, nil
}

// Mapping reports whether a plaintext mapping exists under name, what it is
// stacked on, and how large each of the two is.
//
// The backing device comes from sysfs rather than from device-mapper, because
// the dm ioctls go-luks2 uses expose the table only to whoever loaded it: there
// is no "what is this mapping over" call to make. The kernel publishes the
// stack in /sys/dev/block/<major>:<minor>/slaves, one symlink per device
// underneath, and reading it needs no privilege and no passphrase.
//
// The sizes come from the same tree, for the same reason and one more: the
// BLKGETSIZE64 ioctl needs the device opened, and DRBD refuses every open of a
// Secondary's device, so a measurement that opened would fail on exactly the
// node where the question "has this device outgrown its mapping" is asked
// after a resize. sysfs answers for any block device the kernel has, opened or
// not, and it answers with the kernel's own current capacity — the number
// set_capacity() published, which is the number a fresh Unlock would size the
// mapping from.
func (n Native) Mapping(ctx context.Context, name string) (MappingInfo, bool, error) {
	mapping, err := dmcrypt.Lookup(ctx, name)
	if errors.Is(err, dmcrypt.ErrNotActive) {
		return MappingInfo{}, false, nil
	}
	if err != nil {
		return MappingInfo{}, false, err
	}
	// The kernel's own answer for which device this is, rather than whatever
	// /dev/mapper/<name> currently points at.
	rdev := unix.Mkdev(mapping.Major, mapping.Minor)

	backing, err := backingDevice(sysfsRoot, rdev)
	if err != nil {
		return MappingInfo{}, false, err
	}
	backingRdev, err := blockDeviceNumber(backing)
	if err != nil {
		return MappingInfo{}, false, err
	}

	size, err := deviceSize(sysfsRoot, rdev)
	if err != nil {
		return MappingInfo{}, false, fmt.Errorf("measuring the mapping %s: %w", name, err)
	}
	backingSize, err := deviceSize(sysfsRoot, backingRdev)
	if err != nil {
		return MappingInfo{}, false, fmt.Errorf("measuring %s under the mapping %s: %w", backing, name, err)
	}

	return MappingInfo{
		Backing:          backing,
		BackingID:        formatDeviceID(backingRdev),
		UUID:             mapping.UUID,
		SizeBytes:        size,
		BackingSizeBytes: backingSize,
	}, true, nil
}

// Identity returns a device's major:minor.
func (Native) Identity(ctx context.Context, path string) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	rdev, err := blockDeviceNumber(path)
	if err != nil {
		return "", err
	}
	return formatDeviceID(rdev), nil
}

// blockDeviceNumber returns the device number a path leads to, following symlinks.
func blockDeviceNumber(path string) (uint64, error) {
	info, err := os.Stat(path)
	if err != nil {
		return 0, fmt.Errorf("identifying %s: %w", path, err)
	}
	if info.Mode()&os.ModeDevice == 0 {
		return 0, fmt.Errorf("%s has no device number; it is not a block device", path)
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, fmt.Errorf("identifying %s: the filesystem reported no device number", path)
	}
	return stat.Rdev, nil
}

// formatDeviceID renders a device number as hex major:minor.
func formatDeviceID(rdev uint64) string {
	return fmt.Sprintf("%x:%x", unix.Major(rdev), unix.Minor(rdev))
}

// sysfsRoot is a parameter so tests can supply the fail-closed shapes.
const sysfsRoot = "/sys"

// sysfsSectorBytes is the unit of the sysfs size file, always 512.
const sysfsSectorBytes = 512

// deviceSize returns a block device's current capacity from sysfs; every unreadable shape is an error.
func deviceSize(root string, rdev uint64) (int64, error) {
	path := filepath.Join(root, "dev", "block", fmt.Sprintf("%d:%d", unix.Major(rdev), unix.Minor(rdev)), "size")
	// #nosec G304 -- the path is built from a device number and a sysfs root
	// this package owns; nothing a caller supplies reaches it.
	raw, err := os.ReadFile(path)
	if err != nil {
		return 0, fmt.Errorf("reading %s: %w", path, err)
	}
	sectors, err := strconv.ParseInt(strings.TrimSpace(string(raw)), 10, 64)
	if err != nil {
		return 0, fmt.Errorf("%s reports %q: not a sector count", path, strings.TrimSpace(string(raw)))
	}
	if sectors <= 0 || sectors > math.MaxInt64/sysfsSectorBytes {
		return 0, fmt.Errorf("%s reports %d sectors, which is not a size this package can act on", path, sectors)
	}
	return sectors * sysfsSectorBytes, nil
}

// backingDevice returns the single device a device-mapper device is stacked on, as /dev/mapper/<name> where possible, else /dev/<kname>.
func backingDevice(root string, rdev uint64) (string, error) {
	dir := filepath.Join(root, "dev", "block", fmt.Sprintf("%d:%d", unix.Major(rdev), unix.Minor(rdev)), "slaves")
	entries, err := os.ReadDir(dir)
	if err != nil {
		return "", fmt.Errorf("reading %s: %w", dir, err)
	}

	names := make([]string, 0, len(entries))
	for _, entry := range entries {
		names = append(names, entry.Name())
	}
	if len(names) != 1 {
		return "", fmt.Errorf("%w: %s lists %d", ErrNoBackingDevice, dir, len(names))
	}

	kname := names[0]

	// #nosec G304 -- kname is a directory entry, not a caller-supplied path.
	if dmName, err := os.ReadFile(filepath.Join(root, "class", "block", kname, "dm", "name")); err == nil {
		if trimmed := strings.TrimSpace(string(dmName)); trimmed != "" {
			return "/dev/mapper/" + trimmed, nil
		}
	}
	return "/dev/" + kname, nil
}
