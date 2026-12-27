#!/usr/bin/env bash
# Prove in real containers that the startup privilege guard refuses and passes as it should.
#
#   usage: scripts/preflight-container-matrix.sh [docker-binary]
#   env:   PREFLIGHT_MATRIX_IMAGE  container image (default alpine:3)
#   exit:  0 every row matched, 1 a row did not match or a requirement is missing;
#          a failed probe build exits with the build's own code.
#
# Run it after a change in pkg/preflight. `go test` cannot cover this: the result
# depends on the capabilities, devices and seccomp profile the process starts with.
#
# The seccomp profiles below are for this test only. A deployment adds the three
# keyring syscalls to its own runtime's default profile; see pkg/preflight/doc.go.
#
# Do not use --privileged here: every row would pass and prove nothing.
set -euo pipefail

DOCKER="${1:-docker}"
IMAGE="${PREFLIGHT_MATRIX_IMAGE:-alpine:3}"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

command -v "$DOCKER" >/dev/null 2>&1 || {
	echo "preflight-matrix: $DOCKER is not on PATH; this demonstration needs a container runtime" >&2
	exit 1
}
"$DOCKER" info >/dev/null 2>&1 || {
	echo "preflight-matrix: cannot talk to the container runtime" >&2
	exit 1
}
[ -e /dev/mapper/control ] || {
	echo "preflight-matrix: this host has no /dev/mapper/control, so there is nothing to pass into a container" >&2
	exit 1
}

# ---------------------------------------------------------------------------
# the probe binary: the library's own entry point, nothing simulated
# ---------------------------------------------------------------------------
mkdir -p "$WORK/cmd"
cat >"$WORK/cmd/main.go" <<'GO'
package main

import (
	"context"
	"fmt"
	"os"

	"github.com/jeremyhahn/go-blockstore/pkg/preflight"
)

func main() {
	wanted := []preflight.Capability{
		preflight.CapabilityDeviceMapper,
		preflight.CapabilityKernelKeyring,
	}
	switch {
	case len(os.Args) > 1 && os.Args[1] == "mount":
		wanted = []preflight.Capability{preflight.CapabilityMount}
	case len(os.Args) > 1 && os.Args[1] == "net-admin":
		wanted = []preflight.Capability{preflight.CapabilityNetAdmin}
	case len(os.Args) > 1 && os.Args[1] == "drbd-control":
		wanted = []preflight.Capability{preflight.CapabilityDRBDControl}
	}

	err := preflight.Check(context.Background(), wanted...)
	if err == nil {
		fmt.Println("PASS")
		return
	}
	fmt.Println("REFUSED")
	fmt.Println(err)
	os.Exit(1)
}
GO

# The probe imports the module, so it is built inside it, in a directory this
# script removes. A failed build must stop the run.
echo "→ building the probe against this working tree"
STAGE="$ROOT/.preflight-matrix-tmp"
rm -rf "$STAGE"
mkdir -p "$STAGE"
trap 'rm -rf "$WORK" "$STAGE"' EXIT
cp "$WORK/cmd/main.go" "$STAGE/main.go"
( cd "$ROOT" && CGO_ENABLED=0 go build -o "$WORK/preflight-probe" ./.preflight-matrix-tmp )

# ---------------------------------------------------------------------------
# the seccomp profiles
# ---------------------------------------------------------------------------
# Deny by default; allow what the probe and the container start-up need. The socket
# calls at the end serve the replicated backend: generic netlink to the DRBD module
# and the ethtool ioctl that tests CAP_NET_ADMIN.
KEYRING_SYSCALLS='"add_key","keyctl","request_key",'
BASE_SYSCALLS='
"arch_prctl","brk","capget","capset","chdir","clone","clone3","close","dup","dup2","dup3",
"epoll_create1","epoll_ctl","epoll_pwait","eventfd2","execve","exit","exit_group","faccessat2",
"fchdir","fchown","fcntl","fstat","fstatfs","futex","getcwd","getdents64","getegid","geteuid",
"getgid","getpgid","getpid","getppid","getrandom","gettid","getuid","ioctl","madvise","mkdirat",
"mlock","mmap","mount","mprotect","munlock","munmap","nanosleep","newfstatat","openat","openat2",
"pipe2","pivot_root","prctl","pread64","prlimit64","read","readlinkat","rseq","rt_sigaction",
"rt_sigprocmask","rt_sigreturn","sched_getaffinity","sched_yield","set_robust_list",
"set_tid_address","setgid","setgroups","sethostname","setsid","setuid","sigaltstack","statfs",
"statx","tgkill","timer_create","timer_delete","timer_settime","umask","umount2","uname",
"unlinkat","wait4","write","writev",
"socket","socketpair","bind","connect","sendto","recvfrom","getsockname","getsockopt","setsockopt"'

profile() { # $1 = output path, $2 = extra syscalls (may be empty)
	cat >"$1" <<EOF
{
  "defaultAction": "SCMP_ACT_ERRNO",
  "defaultErrnoRet": 1,
  "archMap": [
    {
      "architecture": "SCMP_ARCH_X86_64",
      "subArchitectures": ["SCMP_ARCH_X86", "SCMP_ARCH_X32"]
    },
    {
      "architecture": "SCMP_ARCH_AARCH64",
      "subArchitectures": ["SCMP_ARCH_ARM"]
    }
  ],
  "syscalls": [
    { "names": [ $2 $BASE_SYSCALLS ], "action": "SCMP_ACT_ALLOW" }
  ]
}
EOF
}

profile "$WORK/narrow.json" "$KEYRING_SYSCALLS"
profile "$WORK/narrow-without-keyring.json" ""

# Without mount(2), to tell a seccomp denial of mount from an LSM denial.
FULL_BASE="$BASE_SYSCALLS"
BASE_SYSCALLS="$(printf '%s' "$FULL_BASE" | sed 's/"mount",//')"
profile "$WORK/narrow-without-mount.json" "$KEYRING_SYSCALLS"

# Without ioctl, to tell a seccomp denial (EPERM) from a missing capability (EACCES).
BASE_SYSCALLS="$(printf '%s' "$FULL_BASE" | sed 's/"ioctl",//')"
profile "$WORK/narrow-without-ioctl.json" "$KEYRING_SYSCALLS"
BASE_SYSCALLS="$FULL_BASE"

# ---------------------------------------------------------------------------
# the matrix
# ---------------------------------------------------------------------------
failures=0

run_case() { # $1 = name, $2 = expected PASS|REFUSED, $3 = expected substring, $4 = probe mode, rest = docker args
	local name="$1" expect="$2" needle="$3" mode="$4"
	shift 4

	local output status
	set +e
	# --user 0 comes first: docker takes the last one, so a row can pass its own.
	output="$("$DOCKER" run --rm \
		-v "$WORK/preflight-probe:/preflight-probe:ro" \
		--user 0 "$@" "$IMAGE" /preflight-probe "$mode" 2>&1)"
	status=$?
	set -e

	local verdict="REFUSED"
	[ "$status" -eq 0 ] && verdict="PASS"

	if [ "$verdict" != "$expect" ]; then
		echo "✗ $name: got $verdict, expected $expect"
		echo "$output" | sed 's/^/    /'
		failures=$((failures + 1))
		return
	fi
	if [ -n "$needle" ] && ! printf '%s' "$output" | grep -qF "$needle"; then
		echo "✗ $name: the $verdict did not mention '$needle'"
		echo "$output" | sed 's/^/    /'
		failures=$((failures + 1))
		return
	fi
	echo "✓ $name: $verdict"
}

echo
echo "→ the matrix"

run_case "no capabilities, default seccomp" REFUSED "device-mapper is unavailable" dm-keyring

run_case "CAP_SYS_ADMIN + the device, DEFAULT seccomp (the trap)" \
	REFUSED "kernel-keyring is unavailable" dm-keyring \
	--cap-add SYS_ADMIN --device /dev/mapper/control

run_case "the same, minus the keyring syscalls (mutation)" \
	REFUSED "kernel-keyring is unavailable" dm-keyring \
	--cap-add SYS_ADMIN --device /dev/mapper/control \
	--security-opt seccomp="$WORK/narrow-without-keyring.json"

run_case "CAP_SYS_ADMIN + the device + a NARROW profile allowing the three" \
	PASS "" dm-keyring \
	--cap-add SYS_ADMIN --device /dev/mapper/control \
	--security-opt seccomp="$WORK/narrow.json"

# mount(2) answers EPERM for a missing capability and for a seccomp denial, so the
# guard tests the capability with a device-mapper ioctl. One row per verdict.
run_case "mount denied by the default AppArmor profile, with the capability held" \
	REFUSED "[lsm-denied]" mount \
	--cap-add SYS_ADMIN --device /dev/mapper/control \
	--security-opt seccomp="$WORK/narrow.json"

run_case "mount denied by seccomp, with the capability WITNESSED as held" \
	REFUSED "[syscall-blocked]" mount \
	--cap-add SYS_ADMIN --device /dev/mapper/control \
	--security-opt apparmor=unconfined \
	--security-opt seccomp="$WORK/narrow-without-mount.json"

run_case "mount denied with no witness available, reported as ambiguous" \
	REFUSED "[privilege-or-policy]" mount \
	--security-opt apparmor=unconfined

# For device-mapper, the kernel's capability check answers EACCES and a seccomp
# denial of ioctl answers EPERM. The two need different remedies.
run_case "device-mapper denied by the kernel capability check (EACCES)" \
	REFUSED "[privilege-missing]" dm-keyring \
	--device /dev/mapper/control \
	--security-opt seccomp="$WORK/narrow.json"

run_case "device-mapper denied by seccomp on ioctl (EPERM), capability held" \
	REFUSED "[syscall-blocked]" dm-keyring \
	--cap-add SYS_ADMIN --device /dev/mapper/control \
	--security-opt seccomp="$WORK/narrow-without-ioctl.json"

# Opening the node can also fail on the device cgroup (as with a Kubernetes
# hostPath) or on the node's own permissions.
run_case "the node is bind-mounted but not allowed by the device cgroup" \
	REFUSED "[device-access-denied]" dm-keyring \
	--cap-add SYS_ADMIN -v /dev/mapper/control:/dev/mapper/control \
	--security-opt seccomp="$WORK/narrow.json"

run_case "the node is allowed but the storage component runs as a non-root uid" \
	REFUSED "[device-not-readable]" dm-keyring \
	--cap-add SYS_ADMIN --device /dev/mapper/control \
	--security-opt seccomp="$WORK/narrow.json" --user 65534

# The replicated backend also needs CAP_NET_ADMIN, which device-mapper access does not imply.
run_case "CAP_SYS_ADMIN but no CAP_NET_ADMIN: device-mapper works, DRBD cannot" \
	REFUSED "[privilege-missing]" net-admin \
	--cap-add SYS_ADMIN --device /dev/mapper/control \
	--security-opt seccomp="$WORK/narrow.json"

run_case "--cap-add NET_ADMIN, which is what the replicated backend needs" \
	PASS "" net-admin \
	--cap-add NET_ADMIN \
	--security-opt seccomp="$WORK/narrow.json"

# No capability loads the module, so the refusal must name modprobe.
run_case "the drbd module is not loaded, which no capability can fix" \
	REFUSED "modprobe drbd" drbd-control \
	--cap-add NET_ADMIN --cap-add SYS_ADMIN \
	--security-opt seccomp="$WORK/narrow.json"

echo
if [ "$failures" -ne 0 ]; then
	echo "✗ $failures row(s) did not behave as the guard claims"
	exit 1
fi
echo "✓ the guard refuses every misconfigured container and passes the correct one"
