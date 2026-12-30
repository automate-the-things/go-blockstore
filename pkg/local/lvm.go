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
	"encoding/json"
	"errors"
	"io/fs"
	"math"
	"strconv"
	"strings"
	"time"

	"github.com/jeremyhahn/go-blockstore/internal/mountinfo"
)

// lvFields is the -o column list requested from lvs. The parser below reads
// exactly these, so the two move together.
const lvFields = "lv_name,lv_size,lv_attr,origin,lv_time,data_percent,origin_size,lv_tags"

// lvsReport is the shape of `lvs --reportformat json`. LVM reports every value
// as a string, including the numeric ones.
type lvsReport struct {
	Report []struct {
		LV []struct {
			Name        string `json:"lv_name"`
			Size        string `json:"lv_size"`
			Attr        string `json:"lv_attr"`
			Origin      string `json:"origin"`
			Time        string `json:"lv_time"`
			DataPercent string `json:"data_percent"`
			OriginSize  string `json:"origin_size"`
			Tags        string `json:"lv_tags"`
		} `json:"lv"`
	} `json:"report"`
}

// lvInfo is one logical volume as this provider cares about it.
type lvInfo struct {
	// Name is the logical volume name, which for a provisioned volume is also
	// its volume ID and for a snapshot is also its SnapshotID.
	Name string

	// SizeBytes is the logical volume's size. For a copy-on-write snapshot this
	// is the size of the CoW area, not the size of the origin.
	SizeBytes int64

	// Attr is the lv_attr string. Its fifth character is the state field, where
	// 'a' means active.
	Attr string

	// Origin names the logical volume this one is a snapshot of, empty for a
	// volume that is not a snapshot.
	Origin string

	// CreatedAt is the creation time, zero when lvs reported it in a format
	// this parser does not recognize.
	CreatedAt time.Time

	// DataPercent is how much of a snapshot's CoW area is in use, 0 for a
	// volume that is not a snapshot.
	DataPercent float64

	// Tags are the LVM tags set on the logical volume. This provider sets one,
	// the header tag described on encryptedTagPrefix; anything else here
	// belongs to the operator or to other tooling sharing the volume group, and
	// is read past rather than touched.
	Tags []string

	// OriginSizeBytes is, on a SNAPSHOT, the size its origin had when the
	// snapshot was taken — the size of the image the snapshot presents. It is 0
	// on a volume that is not a snapshot.
	//
	// It is not the origin's current size and must not be confused with it. LVM
	// allows an origin with snapshots to be grown while it is inactive, which is
	// the state this provider leaves volumes in, so the two diverge in ordinary
	// use: measured, growing a 64 MiB origin to 192 MiB left the snapshot
	// reporting an origin_size of 67108864 while the origin's own lv_size read
	// 201326592, and the snapshot device kept presenting 64 MiB.
	OriginSizeBytes int64
}

// active reports whether the logical volume is active on this host.
func (l lvInfo) active() bool {
	return len(l.Attr) >= 5 && l.Attr[4] == 'a'
}

// luksHeaderTags returns every tag on the volume that records a LUKS header
// size. There should be at most one; LVM will happily hold several, so the
// caller decides what to do about it rather than this silently picking.
func (l lvInfo) luksHeaderTags() []string {
	return l.tagsWithPrefix(encryptedTagPrefix)
}

// tagsWithPrefix returns the volume's tags that start with prefix, in the order LVM reported them.
func (l lvInfo) tagsWithPrefix(prefix string) []string {
	var found []string
	for _, t := range l.Tags {
		if strings.HasPrefix(t, prefix) {
			found = append(found, t)
		}
	}
	return found
}

// luksHeaderFromTags returns the tagged header size, distinguishing untagged from unreadable or conflicting tags.
func (l lvInfo) luksHeaderFromTags() (headerBytes int64, tagged bool, err error) {
	found := l.luksHeaderTags()
	switch len(found) {
	case 0:
		return 0, false, nil
	case 1:
		raw := strings.TrimPrefix(found[0], encryptedTagPrefix)
		size, parseErr := strconv.ParseInt(strings.TrimSpace(raw), 10, 64)
		if parseErr != nil {
			return 0, true, &TagError{Tags: found, Reason: "does not record a number"}
		}
		if size <= 0 {
			return 0, true, &TagError{
				Tags:   found,
				Reason: "records a header of " + strconv.FormatInt(size, 10) + " bytes",
			}
		}
		return size, true, nil
	default:
		return 0, true, &TagError{Tags: found, Reason: "disagreeing header tags"}
	}
}

// isSnapshot reports whether the logical volume is a snapshot of another.
func (l lvInfo) isSnapshot() bool {
	return l.Origin != ""
}

// usedBytes is a snapshot's occupied CoW space, or 0 when inactive.
func (l lvInfo) usedBytes() int64 {
	return int64(float64(l.SizeBytes) * l.DataPercent / 100)
}

// lvTimeLayouts are lv_time formats; CreatedAt stays zero if none fit.
var lvTimeLayouts = []string{
	"2006-01-02 15:04:05 -0700",
	"2006-01-02 15:04:05 Z0700",
	"2006-01-02T15:04:05-0700",
	time.RFC3339,
}

// parseLVTags splits the comma-separated lv_tags column, dropping empty entries.
func parseLVTags(raw string) []string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil
	}
	var tags []string
	for _, tag := range strings.Split(trimmed, ",") {
		if tag = strings.TrimSpace(tag); tag != "" {
			tags = append(tags, tag)
		}
	}
	return tags
}

func parseLVTime(s string) time.Time {
	s = strings.TrimSpace(s)
	if s == "" {
		return time.Time{}
	}
	for _, layout := range lvTimeLayouts {
		if t, err := time.Parse(layout, s); err == nil {
			return t
		}
	}
	return time.Time{}
}

// listLVs returns every LV in the volume group, so absence is an empty result rather than an exit code.
func (p *Provider) listLVs(ctx context.Context) ([]lvInfo, error) {
	out, err := p.runner.Run(ctx, nil, "lvs",
		"--reportformat", "json",
		"--units", "b",
		"--nosuffix",
		"-o", lvFields,
		p.volumeGroup,
	)
	if err != nil {
		return nil, &LVMError{Op: opList, Ref: p.volumeGroup, Err: err}
	}

	var report lvsReport
	if err := json.Unmarshal(out, &report); err != nil {
		return nil, &LVMReportError{Tool: toolLVS, Ref: p.volumeGroup, Err: err}
	}

	var infos []lvInfo
	for _, r := range report.Report {
		// Indexed rather than ranged by value: one lvs row is several strings
		// and copying each one per iteration is what gocritic's rangeValCopy is
		// about. Nothing below mutates the row.
		for i := range r.LV {
			lv := &r.LV[i]
			info := lvInfo{
				Name:      lv.Name,
				Attr:      lv.Attr,
				Origin:    lv.Origin,
				CreatedAt: parseLVTime(lv.Time),
				Tags:      parseLVTags(lv.Tags),
			}

			size, err := parseLVNumber(lv.Size)
			if err != nil {
				return nil, reportedLV(fieldSize, lv.Size, p.lvRef(lv.Name), err)
			}
			info.SizeBytes = int64(size)

			// data_percent is empty for plain volumes and inactive snapshots; empty on an active snapshot is malformed.
			if raw := strings.TrimSpace(lv.DataPercent); raw != "" {
				pct, pctErr := parseLVNumber(raw)
				if pctErr != nil {
					return nil, reportedLV(fieldDataPercent, lv.DataPercent, p.lvRef(lv.Name), pctErr)
				}
				if pct > 100 {
					return nil, reportedLV(fieldDataPercent, lv.DataPercent, p.lvRef(lv.Name), errPercentTooLarge)
				}
				info.DataPercent = pct
			} else if info.isSnapshot() && info.active() {
				return nil, &LVMReportError{Tool: toolLVS, Field: fieldDataPercent, Ref: p.lvRef(lv.Name)}
			}

			// origin_size is required on a snapshot and ignored elsewhere.
			if raw := strings.TrimSpace(lv.OriginSize); raw != "" {
				originSize, sizeErr := parseLVNumber(raw)
				if sizeErr != nil {
					return nil, reportedLV(fieldOriginSize, lv.OriginSize, p.lvRef(lv.Name), sizeErr)
				}
				info.OriginSizeBytes = int64(originSize)
			} else if info.isSnapshot() {
				return nil, &LVMReportError{Tool: toolLVS, Field: fieldOriginSize, Ref: p.lvRef(lv.Name)}
			}

			infos = append(infos, info)
		}
	}
	return infos, nil
}

// maxInt64Float is 2^63, the first float64 too large for an int64.
const maxInt64Float = float64(math.MaxInt64)

// parseLVNumber reads a numeric lvs column, refusing anything not finite and non-negative, and anything from maxInt64Float up.
func parseLVNumber(raw string) (float64, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return 0, errNumberEmpty
	}
	v, err := strconv.ParseFloat(trimmed, 64)
	if err != nil {
		return 0, errNumberMalformed
	}
	if math.IsNaN(v) || math.IsInf(v, 0) {
		return 0, errNumberNotFinite
	}
	if v < 0 {
		return 0, errNumberNegative
	}
	if v >= maxInt64Float {
		return 0, errNumberTooLarge
	}
	return v, nil
}

// vgsReport is the shape of `vgs --reportformat json`.
type vgsReport struct {
	Report []struct {
		VG []struct {
			ExtentSize string `json:"vg_extent_size"`
		} `json:"vg"`
	} `json:"report"`
}

// extentSize returns the volume group's extent size, so Resize can tell a shrink from a rounded repeat.
func (p *Provider) extentSize(ctx context.Context) (int64, error) {
	out, err := p.runner.Run(ctx, nil, "vgs",
		"--reportformat", "json",
		"--units", "b",
		"--nosuffix",
		"-o", "vg_extent_size",
		p.volumeGroup,
	)
	if err != nil {
		return 0, &LVMError{Op: opExtentSize, Ref: p.volumeGroup, Err: err}
	}

	var report vgsReport
	if err := json.Unmarshal(out, &report); err != nil {
		return 0, &LVMReportError{Tool: toolVGS, Ref: p.volumeGroup, Err: err}
	}
	for _, r := range report.Report {
		for _, vg := range r.VG {
			size, err := parseLVNumber(vg.ExtentSize)
			if err == nil && size > 0 {
				return int64(size), nil
			}
		}
	}
	return 0, &LVMReportError{Tool: toolVGS, Field: fieldExtentSize, Ref: p.volumeGroup}
}

// maxRoundableBytes is the largest byte count roundUpToExtent can take for a
// given extent size without the addition inside it overflowing.
func maxRoundableBytes(extent int64) int64 {
	if extent <= 1 {
		return math.MaxInt64
	}
	return math.MaxInt64 - (extent - 1)
}

// maxUsableBytes is the largest usable capacity whose overhead addition and extent rounding do not overflow.
func maxUsableBytes(extent, overhead int64) int64 {
	limit := maxRoundableBytes(extent)
	if overhead >= limit {
		return 0
	}
	return limit - overhead
}

// usableBytes is backing minus overhead, floored at zero.
func usableBytes(backing, overhead int64) int64 {
	if backing <= overhead {
		return 0
	}
	return backing - overhead
}

// roundUpToExtent rounds bytes up to whole extents; bytes must not exceed maxRoundableBytes(extent).
func roundUpToExtent(bytes, extent int64) int64 {
	if extent <= 0 {
		return bytes
	}
	if bytes > maxRoundableBytes(extent) {
		return bytes
	}
	return ((bytes + extent - 1) / extent) * extent
}

// lookupLV finds one logical volume by name in a listing.
func lookupLV(lvs []lvInfo, name string) (lvInfo, bool) {
	for _, lv := range lvs {
		if lv.Name == name {
			return lv, true
		}
	}
	return lvInfo{}, false
}

// lvPath is the device path LVM creates for a logical volume.
func (p *Provider) lvPath(name string) string {
	return "/dev/" + p.volumeGroup + "/" + name
}

// lvRef is the "vg/lv" reference the lvm tools take as an argument.
func (p *Provider) lvRef(name string) string {
	return p.volumeGroup + "/" + name
}

// activate makes an LV's device node available; --yes answers lvchange's snapshot prompt.
func (p *Provider) activate(ctx context.Context, name string) error {
	if _, err := p.runner.Run(ctx, nil, "lvchange", "--activate", "y", "--yes", p.lvRef(name)); err != nil {
		return &LVMError{Op: opActivate, Ref: p.lvRef(name), Err: err}
	}
	return nil
}

// deactivate withdraws a logical volume's device node.
func (p *Provider) deactivate(ctx context.Context, name string) error {
	if _, err := p.runner.Run(ctx, nil, "lvchange", "--activate", "n", "--yes", p.lvRef(name)); err != nil {
		return &LVMError{Op: opDeactivate, Ref: p.lvRef(name), Err: err}
	}
	return nil
}

// autoActivationOff keeps udev and boot from reactivating detached volumes; needs LVM 2.03.12 or newer.
var autoActivationOff = []string{"--setautoactivation", "n"}

// addTag records a tag on an LV; adding an existing tag is a no-op.
func (p *Provider) addTag(ctx context.Context, name, tag string) error {
	if _, err := p.runner.Run(ctx, nil, "lvchange", "--addtag", tag, p.lvRef(name)); err != nil {
		return &LVMError{Op: opTag, Ref: p.lvRef(name), Tags: []string{tag}, Err: err}
	}
	return nil
}

// deleteHeaderTags removes every header tag from a volume; --deltag of an absent tag exits 0.
func (p *Provider) deleteHeaderTags(ctx context.Context, name string, tags []string) error {
	args := make([]string, 0, 2*len(tags)+1)
	for _, tag := range tags {
		args = append(args, "--deltag", tag)
	}
	args = append(args, p.lvRef(name))

	if _, err := p.runner.Run(ctx, nil, "lvchange", args...); err != nil {
		return &LVMError{Op: opUntag, Ref: p.lvRef(name), Tags: tags, Err: err}
	}
	return nil
}

// retagLUKSHeader replaces the stale tags with want in one lvchange (--deltag
// then --addtag), so the volume is never untagged or double-tagged. It serves
// any tag: the header tag and the ownership record both go through it.
func (p *Provider) retagLUKSHeader(ctx context.Context, name string, stale []string, want string) error {
	args := make([]string, 0, 2*len(stale)+3)
	for _, tag := range stale {
		if tag != want {
			args = append(args, "--deltag", tag)
		}
	}
	args = append(args, "--addtag", want, p.lvRef(name))

	if _, err := p.runner.Run(ctx, nil, "lvchange", args...); err != nil {
		return &LVMError{Op: opRetag, Ref: p.lvRef(name), Tags: []string{want}, Err: err}
	}
	return nil
}

// createLV creates an LV of the given size in bytes; LVM rounds up to whole extents.
func (p *Provider) createLV(ctx context.Context, name string, sizeBytes int64) error {
	args := append([]string{
		"--yes",
		"--name", name,
		"--size", strconv.FormatInt(sizeBytes, 10) + "b",
	}, autoActivationOff...)
	args = append(args, p.volumeGroup)

	if _, err := p.runner.Run(ctx, nil, "lvcreate", args...); err != nil {
		return &LVMError{Op: opCreate, Ref: p.lvRef(name), Err: err}
	}
	return nil
}

// removeLV destroys a logical volume.
func (p *Provider) removeLV(ctx context.Context, name string) error {
	if _, err := p.runner.Run(ctx, nil, "lvremove", "--force", p.lvRef(name)); err != nil {
		return &LVMError{Op: opRemove, Ref: p.lvRef(name), Err: err}
	}
	return nil
}

// blkidNoSignature is blkid's exit status for no signature, conflicting signatures, no device, and a device it could
// not open; only the last comes with text on standard error. Other non-zero statuses are failures.
const blkidNoSignature = 2

// blkidAmbivalent is the exit status that blkid's manual page gives for conflicting signatures; the versions measured
// exit with blkidNoSignature.
const blkidAmbivalent = 8

// probeFSType returns blkid's TYPE for a device, "" only for a silent blkidNoSignature, and an error otherwise.
// "" does not show that the device is there, nor that it is empty; see settledFSType. The low-level probe (-p) reads
// the device itself: without it, blkid can answer from its cache, and is silent about a device it may not read.
func (p *Provider) probeFSType(ctx context.Context, device string) (string, error) {
	out, err := p.runner.Run(ctx, nil, "blkid", "-p", "-o", "export", device)
	if err != nil {
		exitErr, ok := asExitError(err)
		if ok && exitErr.Code == blkidNoSignature && exitErr.Stderr == "" {
			return "", nil
		}
		if ok && exitErr.Code == blkidAmbivalent {
			err = errors.Join(ErrDeviceHasSignatures, err)
		}
		return "", &LVMError{Op: opProbe, Ref: device, Err: err}
	}
	// A zero exit must carry a TYPE; output without one is an error, not a raw device.
	var types []string
	for _, line := range strings.Split(string(out), "\n") {
		key, value, found := strings.Cut(strings.TrimSpace(line), "=")
		if found && key == "TYPE" && value != "" {
			types = append(types, value)
		}
	}
	switch len(types) {
	case 1:
		return types[0], nil
	case 0:
		return "", &LVMReportError{Tool: toolBlkid, Field: fieldType, Ref: device}
	default:
		return "", &LVMReportError{Tool: toolBlkid, Field: fieldType, Values: types, Ref: device}
	}
}

// requireNoSignature reports a device that blkid is silent about and that is not empty. wipefs lists each signature on
// its own, so it also shows those that conflict.
func (p *Provider) requireNoSignature(ctx context.Context, device string) error {
	out, err := p.runner.Run(ctx, nil, "wipefs", "--no-act", "--noheadings", device)
	if err == nil && strings.TrimSpace(string(out)) != "" {
		err = ErrDeviceHasSignatures
	}
	if err != nil {
		return &LVMError{Op: opProbe, Ref: device, Err: err}
	}
	return nil
}

// requireDevice reports a path that is missing or no usable device, such as a regular file, for settledFSType, and a
// context that ended by the end of the lookup. The mount table answers for the path when it can. A table that fails for
// another reason says nothing about the path, and blkid and wipefs read a regular file as readily as a device, so the
// path itself then has to be a block device. The table looks at the context only before it reads, and the check of the
// path never does, so the context is asked after each.
func (p *Provider) requireDevice(ctx context.Context, device string) error {
	_, err := p.mountpointsFor(ctx, device)
	ctxErr := ctx.Err()
	if err != nil && ctxErr == nil && !isUnidentified(err, device) &&
		!errors.Is(err, context.Canceled) && !errors.Is(err, context.DeadlineExceeded) {
		tableErr := err
		_, _, err = p.deviceNumber(device)
		if ctxErr = ctx.Err(); ctxErr != nil {
			err = errors.Join(tableErr, err)
		}
	}
	if ctxErr != nil && !errors.Is(err, ctxErr) {
		err = errors.Join(ctxErr, err)
	}
	if err != nil {
		return &LVMError{Op: opProbe, Ref: device, Err: err}
	}
	return nil
}

// settledFSType is probeFSType for a caller that acts on the answer. Each answer counts only when requireDevice passes
// after it, also when the mount table cannot be read: blkid is silent about a missing device, and it names the type of
// an image in a regular file. "" also needs a second probe that gives it, for a node that was late for the first, and
// nothing listed on the device.
func (p *Provider) settledFSType(ctx context.Context, device string) (string, error) {
	for range 2 {
		fsType, err := p.probeFSType(ctx, device)
		if err != nil {
			return "", err
		}
		if deviceErr := p.requireDevice(ctx, device); deviceErr != nil {
			return "", deviceErr
		}
		if fsType != "" {
			return fsType, nil
		}
	}
	return "", p.requireNoSignature(ctx, device)
}

// isUnidentified reports whether err, from a mount-table lookup of device, is about the device and not about the
// table. A table from outside this module names the device in an fs.PathError.
func isUnidentified(err error, device string) bool {
	if mountinfo.IsMissingDevice(err, device) {
		return true
	}
	var deviceErr *mountinfo.DeviceError
	if errors.As(err, &deviceErr) && deviceErr.Path == device {
		return true
	}
	var pathErr *fs.PathError
	return errors.As(err, &pathErr) && pathErr.Path == device
}

// dmName composes LVM's device-mapper name, doubling hyphens in each component ("bs-p9"/"my-vol" -> "bs--p9-my--vol").
func dmName(vg, lv string) string {
	return strings.ReplaceAll(vg, "-", "--") + "-" + strings.ReplaceAll(lv, "-", "--")
}

// mountpointsFor returns every path the volume is mounted at, matched by major:minor; an unreadable mount table is an error.
func (p *Provider) mountpointsFor(ctx context.Context, device string) ([]string, error) {
	if device == "" {
		return []string{}, nil
	}
	return p.mountTable.MountPointsFor(ctx, device)
}

// visibleMountpointsFor returns the paths where the volume is the visible filesystem, the set safe to unmount by path.
func (p *Provider) visibleMountpointsFor(ctx context.Context, device string) ([]string, error) {
	if device == "" {
		return []string{}, nil
	}
	return p.mountTable.VisibleMountPointsFor(ctx, device)
}
