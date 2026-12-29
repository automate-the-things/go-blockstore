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

package preflight

import (
	"context"
	"errors"
	"strings"
	"syscall"
	"testing"
)

// TestCapabilityErrorRendersEverythingAnOperatorNeeds checks the message
// carries all four parts plus the remedy, because this string is very often the
// only artifact anybody sees of a crashed container.
func TestCapabilityErrorRendersEverythingAnOperatorNeeds(t *testing.T) {
	err := &CapabilityError{
		Capability: CapabilityKernelKeyring,
		Cause:      CauseSyscallBlocked,
		Probe:      "adding a throwaway key",
		Err:        errors.New("operation not permitted"),
	}

	msg := err.Error()
	for _, want := range []string{
		"kernel-keyring",
		"adding a throwaway key",
		"operation not permitted",
		"syscall-blocked",
		"CAP_SYS_ADMIN does NOT lift a seccomp denial",
	} {
		if !strings.Contains(msg, want) {
			t.Errorf("the message is missing %q:\n%s", want, msg)
		}
	}
}

// TestCapabilityErrorRendersWithoutAnUnderlyingError covers the structural
// refusals — an unsupported platform has no errno — which must not render as a
// dangling colon or panic.
func TestCapabilityErrorRendersWithoutAnUnderlyingError(t *testing.T) {
	err := &CapabilityError{
		Capability: CapabilityMount,
		Cause:      CausePlatformUnsupported,
		Probe:      "checking mount on this platform",
	}

	msg := err.Error()
	if strings.Contains(msg, ": [") {
		t.Errorf("the message has an empty error slot:\n%s", msg)
	}
	if !strings.Contains(msg, "platform-unsupported") {
		t.Errorf("the message does not name the cause:\n%s", msg)
	}
	if err.Unwrap() != nil {
		t.Error("Unwrap returned something for an error with no cause underneath")
	}
}

// TestCapabilityErrorUnwrapsToTheKernelsAnswer keeps errno matching working
// through the wrapper.
func TestCapabilityErrorUnwrapsToTheKernelsAnswer(t *testing.T) {
	underlying := errors.New("the kernel said no")
	err := &CapabilityError{Capability: CapabilityMount, Cause: CausePrivilegeMissing, Probe: "p", Err: underlying}

	if !errors.Is(err, underlying) {
		t.Error("the underlying error is not reachable with errors.Is")
	}
	if !errors.Is(err.Unwrap(), underlying) {
		t.Error("Unwrap did not return the underlying error")
	}
}

// TestCapabilityErrorMatchesItsCauseSentinelAndTheRoot is the matching contract
// callers write branches against: one sentinel per cause, and one root that
// matches everything.
func TestCapabilityErrorMatchesItsCauseSentinelAndTheRoot(t *testing.T) {
	for cause, sentinel := range causeSentinels {
		t.Run(string(cause), func(t *testing.T) {
			err := &CapabilityError{Capability: CapabilityMount, Cause: cause, Probe: "p"}

			if !errors.Is(err, sentinel) {
				t.Errorf("a %s failure does not match its own sentinel", cause)
			}
			if !errors.Is(err, ErrUnavailable) {
				t.Errorf("a %s failure does not match the root ErrUnavailable", cause)
			}
			for otherCause, other := range causeSentinels {
				if otherCause == cause {
					continue
				}
				if errors.Is(err, other) {
					t.Errorf("a %s failure also matches the %s sentinel; the branches would collide", cause, otherCause)
				}
			}
		})
	}
}

// TestCapabilityErrorWithAnUnmappedCauseStillMatchesTheRoot is the fail-closed
// direction for a cause nobody has wired a sentinel for: it must still reach a
// caller's catch-all rather than matching nothing.
func TestCapabilityErrorWithAnUnmappedCauseStillMatchesTheRoot(t *testing.T) {
	err := &CapabilityError{Capability: CapabilityMount, Cause: Cause("invented"), Probe: "p"}

	if !errors.Is(err, ErrUnavailable) {
		t.Error("a failure with an unmapped cause does not match ErrUnavailable")
	}
	if errors.Is(err, ErrPrivilegeMissing) {
		t.Error("a failure with an unmapped cause matched a specific sentinel")
	}
}

// TestRemedyIsSpecificWhereThereIsASpecificAnswer checks the per-capability
// remedy wins over the per-cause fallback, since the specific one names the
// actual flag.
func TestRemedyIsSpecificWhereThereIsASpecificAnswer(t *testing.T) {
	specific := (&CapabilityError{Capability: CapabilityDeviceMapper, Cause: CauseDeviceMissing}).Remedy()
	if !strings.Contains(specific, "--device /dev/mapper/control") {
		t.Errorf("the device-mapper/device-missing remedy does not name the flag:\n%s", specific)
	}

	fallback := (&CapabilityError{Capability: CapabilityMount, Cause: CauseDeviceMissing}).Remedy()
	if fallback == specific {
		t.Error("a capability with no specific row got the other capability's remedy")
	}
	if !strings.Contains(fallback, "device node") {
		t.Errorf("the per-cause fallback is not about a device node:\n%s", fallback)
	}
}

// TestMissingDeviceRemedyAgreesWithTheDeniedOne keeps the remedy for a missing
// control node from sending a Kubernetes operator into the next refusal: a
// hostPath makes the node visible without allowing the container to open it.
func TestMissingDeviceRemedyAgreesWithTheDeniedOne(t *testing.T) {
	remedy := (&CapabilityError{Capability: CapabilityDeviceMapper, Cause: CauseDeviceMissing}).Remedy()
	_, kubernetes, found := strings.Cut(remedy, "Kubernetes:")
	if !found {
		t.Fatalf("the remedy has no Kubernetes part:\n%s", remedy)
	}
	for _, want := range []string{"allowed to the container", "device plugin", "hostPath volume alone is not enough"} {
		if !strings.Contains(kubernetes, want) {
			t.Errorf("the Kubernetes part does not say %q:\n%s", want, kubernetes)
		}
	}
	if !strings.Contains(remedy, "--cap-add SYS_ADMIN alone will not fix this") {
		t.Errorf("the remedy no longer says that a capability does not create the node:\n%s", remedy)
	}
}

// TestKeyQuotaRemedySaysWhenAnEntryIsReleased pins how long an activation holds
// its keyring entry: across the load and the resume of the mapping, not for one
// ioctl.
func TestKeyQuotaRemedySaysWhenAnEntryIsReleased(t *testing.T) {
	remedy := (&CapabilityError{Capability: CapabilityKernelKeyring, Cause: CauseResourceExhausted}).Remedy()
	if strings.Contains(remedy, "ioctl returns") {
		t.Errorf("the remedy ties the release to a single ioctl:\n%s", remedy)
	}
	if !strings.Contains(remedy, "while the mapping is loaded and resumed") {
		t.Errorf("the remedy does not say how long an entry is held:\n%s", remedy)
	}
}

// TestMountRemedyDoesNotOverstateTheWitness covers a witness that opened the
// control node and still could not decide, which is ambiguous as well.
func TestMountRemedyDoesNotOverstateTheWitness(t *testing.T) {
	remedy := (&CapabilityError{Capability: CapabilityMount, Cause: CausePrivilegeOrPolicy}).Remedy()
	if !strings.Contains(remedy, "was inconclusive") {
		t.Errorf("the remedy names one reason for a witness that can fail in several ways:\n%s", remedy)
	}
	if !strings.Contains(remedy, "CHECK BOTH") {
		t.Errorf("the remedy no longer asks for both checks:\n%s", remedy)
	}
}

// drbdRemedyModule and drbdRemedySocket are what the two remedies of the family lookup have to say.
var (
	drbdRemedyModule = []string{"drbd kernel module is not loaded", "modprobe drbd"}
	drbdRemedySocket = []string{
		"never reached the registry", "nothing is known about the drbd module", "loading drbd will not fix this",
		"does not say which", "AF_NETLINK", "RestrictAddressFamilies=", "container runtime",
		"kernel with networking and generic netlink",
	}
)

// drbdRemedyCase is an error of the family lookup and what its remedy must and must not say.
type drbdRemedyCase struct {
	err       error
	cause     Cause
	want, not []string
}

func checkDRBDRemedies(t *testing.T, cases map[string]drbdRemedyCase) {
	t.Helper()
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			remedy := (&CapabilityError{Capability: CapabilityDRBDControl, Cause: tc.cause, Err: tc.err}).Remedy()
			for _, want := range tc.want {
				if !strings.Contains(remedy, want) {
					t.Errorf("the remedy does not say %q:\n%s", want, remedy)
				}
			}
			for _, not := range tc.not {
				if strings.Contains(remedy, not) {
					t.Errorf("the remedy says %q, which is the other condition:\n%s", not, remedy)
				}
			}
		})
	}
}

// TestDRBDRemedyForAnAbsentFamily: an absent family says nothing about a refused socket, so
// its remedy gives only the module's fix.
func TestDRBDRemedyForAnAbsentFamily(t *testing.T) {
	notSocket := append([]string{"address family", "protocol"}, drbdRemedySocket...)
	checkDRBDRemedies(t, map[string]drbdRemedyCase{
		"the family is absent":      {syscall.ENOENT, CauseKernelUnsupported, drbdRemedyModule, notSocket},
		"no underlying error":       {nil, CauseKernelUnsupported, drbdRemedyModule, notSocket},
		"an error without an errno": {errors.New("no such family"), CauseKernelUnsupported, drbdRemedyModule, drbdRemedySocket},
	})
}

// TestTheSocketRemedyNamesThePolicyBeforeTheKernel: a policy and a kernel refuse the socket with the
// same errno, and the policy is the cheaper one to check.
func TestTheSocketRemedyNamesThePolicyBeforeTheKernel(t *testing.T) {
	remedy := genericNetlinkRemedy
	policy := strings.Index(remedy, "RestrictAddressFamilies=")
	kernel := strings.Index(remedy, "on a kernel with")
	if policy < 0 || kernel < 0 || policy > kernel {
		t.Errorf("the remedy does not name the policy first and the kernel second:\n%s", remedy)
	}
	if strings.Contains(remedy, "This kernel offers no") {
		t.Errorf("the remedy blames the kernel, which the errno does not establish:\n%s", remedy)
	}
}

// TestOnlyAMarkedSocketErrorGetsTheSocketRemedy: Remedy goes by the mark, which every system can read.
func TestOnlyAMarkedSocketErrorGetsTheSocketRemedy(t *testing.T) {
	for marked, want := range map[bool]string{true: genericNetlinkRemedy, false: causeRemedies[CauseIndeterminate]} {
		refused := &genlSocketError{err: errors.New("refused"), policyOrKernel: marked}
		remedy := (&CapabilityError{Capability: CapabilityDRBDControl, Cause: CauseIndeterminate, Err: refused}).Remedy()
		if remedy != want {
			t.Errorf("policyOrKernel=%t got another remedy:\n%s", marked, remedy)
		}
	}
}

// mountIDFinding is an error of a mount table that says whether the mount ID was what it lacked.
type mountIDFinding bool

func (mountIDFinding) Error() string            { return "the mount table is no help" }
func (lacks mountIDFinding) LacksMountID() bool { return bool(lacks) }

// TestOnlyAMissingMountIDGetsItsRemedy: without the mark, or for another cause, the remedy is the one from the tables.
func TestOnlyAMissingMountIDGetsItsRemedy(t *testing.T) {
	proc := remedies[remedyKey{CapabilityMountPropagation, CauseIndeterminate}]
	for name, tc := range map[string]struct {
		cause Cause
		err   error
		want  string
	}{
		"marked":             {CauseIndeterminate, mountIDFinding(true), mountIDRemedy},
		"marked and wrapped": {CauseIndeterminate, errors.Join(errors.New("first"), mountIDFinding(true)), mountIDRemedy},
		"the mark says no":   {CauseIndeterminate, mountIDFinding(false), proc},
		"unmarked":           {CauseIndeterminate, errors.New("unreadable"), proc},
		"no error":           {CauseIndeterminate, nil, proc},
		"another cause":      {CauseMountNotPropagated, mountIDFinding(true), mountPropagationRemedy},
	} {
		t.Run(name, func(t *testing.T) {
			remedy := (&CapabilityError{Capability: CapabilityMountPropagation, Cause: tc.cause, Err: tc.err}).Remedy()
			if remedy != tc.want {
				t.Errorf("Remedy = %q, want %q", remedy, tc.want)
			}
		})
	}
}

// Each ethtool read opens its own socket, and any failure of the unprivileged
// one ends in this cause, so the remedy claims neither a shared socket nor that
// the second read was refused.
func TestNetAdminRemedySaysWhatTheProbeDid(t *testing.T) {
	remedy := (&CapabilityError{Capability: CapabilityNetAdmin, Cause: CauseSyscallBlocked}).Remedy()
	for _, wrong := range []string{"same socket", "was refused too"} {
		if strings.Contains(remedy, wrong) {
			t.Errorf("the remedy says %q, which the probe does not establish:\n%s", wrong, remedy)
		}
	}
	for _, want := range []string{"UNPRIVILEGED read on a socket of its own failed too", "seccomp", "socket and ioctl"} {
		if !strings.Contains(remedy, want) {
			t.Errorf("the remedy does not say %q:\n%s", want, remedy)
		}
	}
}

// TestRemedyForAnUnknownCauseSaysSoRatherThanGuessing keeps the guard from
// handing an operator a fix for a condition it did not diagnose.
func TestRemedyForAnUnknownCauseSaysSoRatherThanGuessing(t *testing.T) {
	remedy := (&CapabilityError{Capability: CapabilityMount, Cause: Cause("invented")}).Remedy()
	if !strings.Contains(remedy, "not a condition this package knows a fix for") {
		t.Errorf("an unknown cause produced a confident remedy:\n%s", remedy)
	}
}

// checkPrivilegedAdvice: a mention of --privileged or of seccomp=unconfined is a warning or points at a narrow profile.
func checkPrivilegedAdvice(t *testing.T, name, remedy string) {
	t.Helper()
	if strings.Contains(remedy, "--privileged") && !strings.Contains(remedy, "Do NOT use --privileged") {
		t.Errorf("%s mentions --privileged without warning against it:\n%s", name, remedy)
	}
	if strings.Contains(remedy, "seccomp=unconfined") &&
		!strings.Contains(remedy, "narrow") && !strings.Contains(remedy, "NARROW") {
		t.Errorf("%s offers seccomp=unconfined without pointing at a narrow profile first:\n%s", name, remedy)
	}
}

// TestNoRemedyEverRecommendsPrivileged: every mention of --privileged in a remedy is a warning against it.
func TestNoRemedyEverRecommendsPrivileged(t *testing.T) {
	for key, remedy := range remedies {
		t.Run(string(key.capability)+"/"+string(key.cause), func(t *testing.T) {
			checkPrivilegedAdvice(t, "the remedy", remedy)
		})
	}
	for cause, remedy := range causeRemedies {
		t.Run("fallback/"+string(cause), func(t *testing.T) {
			checkPrivilegedAdvice(t, "the fallback remedy", remedy)
		})
	}
}

// TestPlatformUnsupportedCarriesNoContainerAdvice: platform refusals do not mention --privileged.
func TestPlatformUnsupportedCarriesNoContainerAdvice(t *testing.T) {
	remedy := (&CapabilityError{
		Capability: CapabilityDeviceMapper,
		Cause:      CausePlatformUnsupported,
		Probe:      "p",
	}).Remedy()

	if strings.Contains(remedy, "--privileged") {
		t.Errorf("the platform-unsupported remedy talks about container privileges:\n%s", remedy)
	}
	if !strings.Contains(remedy, "Linux") {
		t.Errorf("the platform-unsupported remedy does not say what the fix is:\n%s", remedy)
	}
}

// TestEveryCauseHasARemedy keeps a new cause from reaching an operator with
// nothing to do about it.
func TestEveryCauseHasARemedy(t *testing.T) {
	for cause := range causeSentinels {
		if _, ok := causeRemedies[cause]; !ok {
			t.Errorf("cause %q has a sentinel but no remedy", cause)
		}
	}
}

// TestEveryPackageFailureReachesTheCatchAll: every refusal matches ErrUnavailable, including an empty or unregistered capability.
func TestEveryPackageFailureReachesTheCatchAll(t *testing.T) {
	cases := map[string]error{
		"an empty capability list": ErrNoCapabilities,
		"an unknown capability":    &UnknownCapabilityError{Capability: Capability("nope")},
		"a probed refusal":         &CapabilityError{Capability: CapabilityMount, Cause: CausePrivilegeMissing},
	}

	for name, err := range cases {
		t.Run(name, func(t *testing.T) {
			if !errors.Is(err, ErrUnavailable) {
				t.Errorf("%v does not match ErrUnavailable, so the documented catch-all misses it", err)
			}
		})
	}

	// The message has to say what went wrong AND that it is not a pass, since
	// this one is reported to a caller who believes it checked something.
	msg := ErrNoCapabilities.Error()
	for _, want := range []string{"no capabilities were requested", "not a pass"} {
		if !strings.Contains(msg, want) {
			t.Errorf("the message is missing %q:\n%s", want, msg)
		}
	}

	// Identity still has to work, or a caller cannot tell the empty-list mistake
	// apart from a real capability failure.
	if !errors.Is(ErrNoCapabilities, ErrNoCapabilities) {
		t.Error("ErrNoCapabilities no longer matches itself")
	}
	if errors.Is(&CapabilityError{Capability: CapabilityMount, Cause: CausePrivilegeMissing}, ErrNoCapabilities) {
		t.Error("a probed refusal matches ErrNoCapabilities")
	}
}

// TestUnknownCapabilityErrorNamesWhatWasMeant checks the message is usable: the
// misspelling and the alternatives.
func TestUnknownCapabilityErrorNamesWhatWasMeant(t *testing.T) {
	err := &UnknownCapabilityError{
		Capability: Capability("device-maper"),
		Known:      []Capability{CapabilityDeviceMapper, CapabilityMount},
	}

	msg := err.Error()
	for _, want := range []string{"device-maper", "device-mapper", "mount"} {
		if !strings.Contains(msg, want) {
			t.Errorf("the message is missing %q:\n%s", want, msg)
		}
	}
}

// TestUnknownCapabilityErrorWithNothingRegisteredStillRenders covers the empty
// case, which is what a Checker built with every probe removed would produce.
func TestUnknownCapabilityErrorWithNothingRegisteredStillRenders(t *testing.T) {
	err := &UnknownCapabilityError{Capability: CapabilityMount}
	if msg := err.Error(); !strings.Contains(msg, "known capabilities are") {
		t.Errorf("the message does not survive an empty Known list:\n%s", msg)
	}
}

// TestMountPropagationVocabulary covers the capability added for the mount-time
// guard. It has no probe on purpose — there is no mount to ask about at startup
// — so what has to hold is that its findings classify, match and render like
// every other one, and that passing it to Check still fails closed.
func TestMountPropagationVocabulary(t *testing.T) {
	err := &CapabilityError{
		Capability: CapabilityMountPropagation,
		Cause:      CauseMountNotPropagated,
		Probe:      "reading the propagation of /mnt/data in /proc/self/mountinfo",
	}

	if !errors.Is(err, ErrMountNotPropagated) {
		t.Error("the finding does not match its own sentinel")
	}
	if !errors.Is(err, ErrUnavailable) {
		t.Error("the finding does not match the root sentinel")
	}
	if errors.Is(err, ErrIndeterminate) {
		t.Error("the finding matches a sentinel for a different cause")
	}

	// The remedy is the whole artifact for this one: nothing about a capability
	// or a syscall filter fixes it, and an operator told to grant CAP_SYS_ADMIN
	// would change nothing and conclude the guard is wrong.
	remedy := err.Remedy()
	for _, want := range []string{"Bidirectional", "HostToContainer", "rshared", "make-rshared", "findmnt"} {
		if !strings.Contains(remedy, want) {
			t.Errorf("the remedy does not mention %q", want)
		}
	}
	if !strings.Contains(remedy, "Do NOT use --privileged") {
		t.Error("the remedy does not carry the --privileged warning")
	}

	// Kubernetes accepts Bidirectional only on a privileged container, so a
	// blanket warning would contradict the fix the same remedy gives.
	if strings.Contains(remedy, neverPrivileged) {
		t.Error("the remedy requires privileged: true and then forbids it without an exception")
	}
	if !strings.Contains(remedy, "only exception") {
		t.Error("the remedy does not say that privileged: true for Bidirectional is an exception")
	}

	// And the rendered error names what was actually looked at.
	if !strings.Contains(err.Error(), "/mnt/data") {
		t.Errorf("the finding does not name the mount: %v", err)
	}
}

// TestMountPropagationHasNoProbe pins the deliberate absence. Check must refuse
// it rather than silently pass a capability nothing can establish at startup.
func TestMountPropagationHasNoProbe(t *testing.T) {
	err := New().Check(context.Background(), CapabilityMountPropagation)
	if err == nil {
		t.Fatal("Check accepted a capability with no probe")
	}

	var unknown *UnknownCapabilityError
	if !errors.As(err, &unknown) {
		t.Fatalf("error is not an *UnknownCapabilityError: %v", err)
	}
	if unknown.Capability != CapabilityMountPropagation {
		t.Errorf("the error names %q", unknown.Capability)
	}
}

// TestIndeterminatePropagationHasItsOwnRemedy covers the case where the guard's
// own check breaks: the remedy has to point at /proc rather than at the mount.
func TestIndeterminatePropagationHasItsOwnRemedy(t *testing.T) {
	err := &CapabilityError{
		Capability: CapabilityMountPropagation,
		Cause:      CauseIndeterminate,
		Probe:      "reading /proc/self/mountinfo",
		Err:        errors.New("no such file or directory"),
	}
	if !strings.Contains(err.Remedy(), "/proc") {
		t.Errorf("the remedy does not point at /proc: %s", err.Remedy())
	}
	// hidepid hides other users' processes, never a process from itself.
	if strings.Contains(err.Remedy(), "hidepid") {
		t.Errorf("the remedy blames hidepid, which cannot hide /proc/self: %s", err.Remedy())
	}
	if !strings.Contains(err.Remedy(), "another PID namespace") {
		t.Errorf("the remedy does not name a /proc of another PID namespace: %s", err.Remedy())
	}
	if !errors.Is(err, ErrIndeterminate) {
		t.Error("an indeterminate propagation finding does not match ErrIndeterminate")
	}
}
