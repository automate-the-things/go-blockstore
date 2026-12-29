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

//go:build drbd

package drbd

import (
	"context"
	"errors"
	"io"
	"os"
	"strconv"

	enclave "github.com/jeremyhahn/go-enclave"

	"github.com/jeremyhahn/go-blockstore/pkg/common"
)

// SecretProvider supplies the shared secret DRBD authenticates a peer with, as
// a locked enclave rather than as bytes.
//
// It is called with the resource name whenever a resource file is generated, so
// an implementation may hold a distinct secret per resource. Both nodes of a
// pair must produce the SAME secret for a resource or they will not
// authenticate, which is a deployment property this package cannot check from
// one side.
//
// The provider TAKES OWNERSHIP of what it is handed and destroys the enclave as
// soon as the secret has been written, so every call returns a fresh enclave
// rather than one the implementation intends to reuse.
//
// The type is an enclave and not a []byte for the reason go-enclave exists: a
// []byte cannot be taken back. Go's collector may copy a heap slice while it
// lives, zeroing the slice a caller still holds reaches neither those copies nor
// anything the scheduler moved, and the bytes are swappable and land in core
// dumps. An enclave's pages are mlock'd, guarded and wiped on release.
//
// WHAT THIS DOES NOT DO, stated plainly because the alternative is implying
// otherwise: it bounds the secret's life in THIS process. It does not protect
// the copy in the resource file. DRBD reads the shared secret from the
// configuration drbdadm parses, so the secret reaches disk by design and no
// amount of care in this process changes that. See the package doc on what the
// .res file is worth.
type SecretProvider func(ctx context.Context, resource string) (enclave.ByteAccess, error)

// FileSecretProvider returns a SecretProvider that reads the secret from a
// file, re-reading it on each call, so a changed file is used for the next
// resource file generated, without restarting the process. Only Provision
// generates one: a volume that already exists keeps the secret in its resource
// file until that file is regenerated and adjusted on both nodes. The file's bytes are the secret, minus trailing
// newline: an operator writing one with a text editor gets a newline they did
// not intend, and unlike a LUKS key file — where the bytes are the passphrase
// and cryptsetup says so — DRBD's shared secret is a string in a config file
// that cannot hold a newline anyway.
//
// The bytes go from the descriptor into locked pages directly, so there is no
// intermediate slice for the collector to have copied first.
func FileSecretProvider(path string) SecretProvider {
	return func(_ context.Context, _ string) (enclave.ByteAccess, error) {
		f, err := os.Open(path) // #nosec G304 -- path is operator configuration, not caller input
		if err != nil {
			return nil, &SecretError{Op: opSecretRead, Err: err}
		}
		defer func() { _ = f.Close() }()

		info, err := f.Stat()
		if err != nil {
			return nil, &SecretError{Op: opSecretSize, Err: err}
		}
		size := info.Size()
		if size <= 0 {
			return nil, &SecretError{Op: opSecretSize, Size: size, Limit: maxSecretFileBytes}
		}
		if size > maxSecretFileBytes {
			return nil, &SecretError{Op: opSecretSize, Size: size, Limit: maxSecretFileBytes}
		}

		enc, err := enclave.NewMemorySized(int(size))
		if err != nil {
			return nil, &SecretError{Op: opSecretLock, Size: size, Err: err}
		}
		if err := enc.WithBytes(func(buf []byte) error {
			if _, readErr := io.ReadFull(f, buf); readErr != nil {
				return &SecretError{Op: opSecretRead, Size: size, Err: readErr}
			}
			return nil
		}); err != nil {
			return nil, errors.Join(err, enc.Destroy())
		}
		return enc, nil
	}
}

// maxSecretFileBytes bounds what FileSecretProvider will lock.
const maxSecretFileBytes = 4096

// maxSharedSecretBytes is DRBD's limit on a shared secret.
const maxSharedSecretBytes = 64

// argSharedSecret names the secret in an ArgumentError.
const argSharedSecret = "replication secret" // #nosec G101 -- the name of the argument, not a credential

// validateSharedSecret allows printable ASCII without space, quote or backslash, within DRBD's length limit, so the secret cannot leave its quotes.
func validateSharedSecret(secret []byte) error {
	if len(secret) == 0 {
		return &common.ArgumentError{Name: argSharedSecret, Reason: "the replication secret is empty"}
	}
	if len(secret) > maxSharedSecretBytes {
		return &common.ArgumentError{
			Name: argSharedSecret,
			Reason: "the replication secret is " + strconv.Itoa(len(secret)) + " bytes, over DRBD's " +
				strconv.Itoa(maxSharedSecretBytes) + "-byte limit",
		}
	}
	// The error names the class and the offset only: errors are logged, and the byte is part of the secret.
	for i, b := range secret {
		switch {
		case b == '"' || b == '\\':
			return &common.ArgumentError{
				Name: argSharedSecret,
				Reason: "the replication secret contains a quote or a backslash at offset " + strconv.Itoa(i) +
					", which would end or escape the quoted string it is written into",
			}
		case b < 0x21 || b > 0x7e:
			// Everything outside printable ASCII, space included. A space is
			// legal inside the quotes but invites a secret whose leading or
			// trailing whitespace nobody can see in a config file.
			return &common.ArgumentError{
				Name: argSharedSecret,
				Reason: "the replication secret contains a space or a byte outside printable ASCII at offset " + strconv.Itoa(i) +
					"; it is written into a text configuration file drbdadm parses",
			}
		}
	}
	return nil
}

// trimSecretFileNewline removes one trailing LF, then one trailing CR, so a CR is removed with or without an LF after it.
func trimSecretFileNewline(b []byte) []byte {
	b = trimSuffixByte(b, '\n')
	return trimSuffixByte(b, '\r')
}

func trimSuffixByte(b []byte, c byte) []byte {
	if len(b) > 0 && b[len(b)-1] == c {
		return b[:len(b)-1]
	}
	return b
}

// writeSharedSecret validates and writes the secret to w from inside the enclave borrow; w must be unbuffered.
func (p *Provider) writeSharedSecret(ctx context.Context, resource string, w io.Writer) error {
	if p.secrets == nil {
		return errNoSecretProvider
	}

	enc, err := p.secrets(ctx, resource)
	if err != nil {
		return &SecretError{Op: opSecretObtain, Resource: resource, Err: err}
	}
	if enc == nil {
		return &SecretError{Op: opSecretObtain, Resource: resource}
	}

	borrowErr := enc.WithBytes(func(buf []byte) error {
		secret := trimSecretFileNewline(buf)
		if err := validateSharedSecret(secret); err != nil {
			return err
		}
		if _, writeErr := w.Write(secret); writeErr != nil {
			return &SecretError{Op: opSecretWrite, Resource: resource, Err: writeErr}
		}
		return nil
	})
	// A Destroy that fails leaves locked pages holding the secret, which is
	// worth reporting whether or not the write succeeded.
	return errors.Join(borrowErr, enc.Destroy())
}

// errNoSecretProvider is a defensive guard in writeSharedSecret. New refuses a
// provider without a secret source unless unauthenticated peers are allowed, and
// writeResourceFile then writes no secret, so callers do not see this error.
var errNoSecretProvider = errors.New("no replication secret provider is configured")

// sharedSecretHash is the peer-authentication HMAC: SHA-256, FIPS-approved, not configurable.
const sharedSecretHash = "sha256"
