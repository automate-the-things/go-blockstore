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

// Close removes the plaintext mapping called name.
//
// The name is used once, to learn the mapping's UUID. The removal is by that UUID, in one
// request that the kernel carries out as a whole, so a mapping that has taken the name
// since is never the one removed, and one that was renamed since is still found.
// dmcrypt.Deactivate removes by name, so it is not used. A mapping whose UUID is gone when
// it is to be removed was removed by somebody else: that is a success.
//
// The integrity layer that go-luks2 puts beneath a mapping with dm-integrity is looked for
// by its own UUID before anything is removed, and removed after the mapping. If that look
// gets no answer, nothing is removed. If the layer stays, the error matches
// dmcrypt.ErrStillLive: the plaintext is gone and the device beneath is still held.
//
// This package makes no mapping without a UUID, and nothing could name such a one for its
// removal, so Close leaves it, with an error of the kind luks2.ErrInvalidArgument. A
// mapping that is in use is tried again for a while, and then reported as dmcrypt.ErrBusy.
// When there is no mapping called name the error matches dmcrypt.ErrNotActive.
func (Native) Close(ctx context.Context, name string) error {
	return closeMapping(ctx, name, liveCloseSteps())
}

// closeSteps are the parts of Close that need device-mapper, and the directories that show
// its devices. They are a parameter so tests can supply their own. status is as in
// openSteps.
type closeSteps struct {
	lookup func(ctx context.Context, name string) (*dmcrypt.Mapping, error)
	status func(uuid string) (*unix.DmIoctl, error)
	// remove removes the target with the UUID. It returns unix.ENXIO when there is none.
	remove func(uuid string) error
	dev    string
	sysfs  string
	// busy is how long a request is tried again while the target is held.
	busy time.Duration
}

// liveCloseSteps are the steps on this host.
func liveCloseSteps() closeSteps {
	return closeSteps{
		lookup: dmcrypt.Lookup,
		status: liveStatus,
		remove: func(uuid string) error { return removeByUUID(mapperControl, uuid) },
		dev:    "/dev",
		sysfs:  sysfsRoot,
		busy:   3 * time.Second, // as long as dmcrypt.Deactivate waits
	}
}

// closeMapping is Close with its steps given.
func closeMapping(ctx context.Context, name string, steps closeSteps) error {
	var target *dmcrypt.Mapping
	err := whileBusy(ctx, steps.busy, func() (err error) {
		target, err = steps.lookup(ctx, name)
		return err
	})
	if err != nil {
		return err
	}
	if target.UUID == "" {
		return &dmcrypt.Error{Op: "Deactivate", Kind: luks2.ErrInvalidArgument,
			Detail: fmt.Sprintf("the mapping %q has no UUID, so it is not one of this library's and was left as it is", name)}
	}
	return removeMapping(ctx, target, steps)
}

// removeMapping removes the mapping with target's UUID, and then its integrity layer.
func removeMapping(ctx context.Context, target *dmcrypt.Mapping, steps closeSteps) error {
	var layer *unix.DmIoctl
	layerUUID := layerUUIDOf(target.UUID)
	if layerUUID != "" {
		var err error
		if layer, err = steps.status(layerUUID); err != nil {
			return &dmcrypt.Error{Op: "Deactivate", Kind: removalKind(err), Err: err,
				Detail: fmt.Sprintf("look for the integrity layer of the mapping %q, which was left as it is", target.Name)}
		}
	}

	err := whileBusy(ctx, steps.busy, func() error { return steps.remove(target.UUID) })
	if err != nil && !errors.Is(err, unix.ENXIO) {
		return &dmcrypt.Error{Op: "Deactivate", Kind: removalKind(err), Err: err,
			Detail: fmt.Sprintf("remove the mapping %q with the UUID %q", target.Name, target.UUID)}
	}
	removeNodes(steps, target.Name, unix.Mkdev(target.Major, target.Minor))
	if layer == nil {
		return nil
	}

	err = whileBusy(ctx, steps.busy, func() error { return steps.remove(layerUUID) })
	if err != nil && !errors.Is(err, unix.ENXIO) {
		return fmt.Errorf("%w: the integrity layer of the mapping %q, %s with the UUID %q, holds the device beneath: %w",
			dmcrypt.ErrStillLive, target.Name, describe(layer), layerUUID, err)
	}
	removeNodes(steps, unix.ByteSliceToString(layer.Name[:]), layer.Dev)
	return nil
}

// removalKind is the kind go-luks2 gives a device-mapper request that failed with err.
func removalKind(err error) error {
	switch {
	case errors.Is(err, unix.EBUSY):
		return dmcrypt.ErrBusy
	case errors.Is(err, os.ErrPermission):
		return dmcrypt.ErrPermissionDenied
	default:
		return luks2.ErrIO
	}
}

// whileBusy makes a request, again and again while it fails with EBUSY, for as long as
// busy. It stops when ctx ends, and returns the last failure when the time is up.
func whileBusy(ctx context.Context, busy time.Duration, request func() error) error {
	deadline := time.Now().Add(busy)
	for delay := 20 * time.Millisecond; ; delay *= 2 {
		err := request()
		remaining := time.Until(deadline)
		if !errors.Is(err, unix.EBUSY) || remaining <= 0 {
			return err
		}
		select {
		case <-ctx.Done():
			return errors.Join(err, ctx.Err())
		case <-time.After(min(delay, remaining)):
		}
	}
}

// removeByUUID removes the target whose UUID is uuid, through the file control. The kernel
// finds it and removes it under one lock.
func removeByUUID(control, uuid string) error {
	// #nosec G304 -- mapperControl, or a test's own file.
	file, err := os.Open(control)
	if err != nil {
		return fmt.Errorf("opening device-mapper's control device: %w", err)
	}
	defer func() { _ = file.Close() }()
	for {
		_, errno := targetIoctl(file, unix.DM_DEV_REMOVE, uuid)
		switch errno {
		case 0:
			return nil
		case unix.EINTR:
		default:
			return fmt.Errorf("asking device-mapper to remove a target by its UUID: %w", errno)
		}
	}
}

// removeNodes removes the nodes a removed target left in /dev where no udev does. Only a
// node with the number dev goes, or a link under name that leads nowhere, and only while
// the kernel has no device with that number: it gives a free number to the next target.
// A node that stays is no failure, as there is nothing behind it.
func removeNodes(steps closeSteps, name string, dev uint64) {
	if _, err := os.Stat(filepath.Join(steps.sysfs, "dev", "block")); err != nil {
		return // this sysfs cannot show that the number is free
	}
	if _, err := os.Stat(filepath.Join(steps.sysfs, "dev", "block", deviceNumber(dev))); !errors.Is(err, os.ErrNotExist) {
		return
	}
	mapped := filepath.Join(steps.dev, "mapper", name)
	if number, err := blockDeviceNumber(mapped); err == nil && number == dev {
		_ = os.Remove(mapped)
	} else if _, linkErr := os.Readlink(mapped); linkErr == nil && errors.Is(err, os.ErrNotExist) {
		_ = os.Remove(mapped)
	}
	node := filepath.Join(steps.dev, fmt.Sprintf("dm-%d", unix.Minor(dev)))
	if number, err := blockDeviceNumber(node); err == nil && number == dev {
		_ = os.Remove(node)
	}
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

// The device-mapper UUID and the suffix of the name of an integrity layer. manager.go has
// the UUID of a mapping.
const (
	layerUUIDPrefix = cryptUUIDPrefix + "SUBDEV-"
	layerNameSuffix = "_dif"
)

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
	_, err := withPinnedVolume(ctx, device, func(v *luks2.Volume) error {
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

// HeaderUUID reports the UUID in a container's header, and the Identity of the device it
// read that from. Like DataOffset it needs no passphrase, and the device has to exist.
func (Native) HeaderUUID(ctx context.Context, device string) (string, string, error) {
	var uuid string
	rdev, err := withPinnedVolume(ctx, device, func(v *luks2.Volume) error {
		header, err := v.Header(ctx)
		if err != nil {
			return err
		}
		uuid = header.UUID()
		return nil
	})
	if err != nil {
		return "", "", err
	}
	if rdev == noDevice {
		return uuid, "", nil
	}
	return uuid, formatDeviceID(rdev), nil
}

// withPinnedVolume runs op on a read-only volume of what device leads to when it is opened,
// and returns that device's number. The path is resolved once, by openNode, as for TestKey.
func withPinnedVolume(ctx context.Context, device string, op func(v *luks2.Volume) error) (uint64, error) {
	if err := ctx.Err(); err != nil {
		return noDevice, &luks2.Error{Op: "Open", Path: device, Kind: err}
	}
	node, rdev, err := openNode(device, readOnly)
	if err != nil {
		return noDevice, err
	}
	defer func() { _ = node.Close() }() // it holds no lock, and nothing was written
	return rdev, withVolumeOn(ctx, node, device, op)
}

// withVolumeOn runs op on a read-only volume of what node is open on, whatever has become
// of device, the path it was opened by. Errors name device.
func withVolumeOn(ctx context.Context, node *os.File, device string, op func(v *luks2.Volume) error) error {
	path := descriptorPath(node)
	if err := withVolume(ctx, path, readOnly, op); err != nil {
		return fmt.Errorf("%s: %w", device, newRenamer(path, device).rename(err))
	}
	return nil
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
