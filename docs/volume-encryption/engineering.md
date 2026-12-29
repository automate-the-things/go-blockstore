# Volume encryption: engineering

> **Status: NORMATIVE** · Scope: volume-encryption · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

## Exported surface

`internal/luks` cannot be imported from outside the module. Both provider packages re-export what callers need.

| Name | `pkg/local` | `pkg/drbd` | Purpose |
|---|---|---|---|
| `KeyProvider` | yes | yes | `func(ctx context.Context, volID string) (enclave.ByteAccess, error)` |
| `FileKeyProvider(path)` | yes | yes | Reads a file on every call |
| `StaticKeyProvider(stored)` | yes | yes | Clones one passphrase held in locked memory |
| `Options.KeyProvider` | yes | | Sets the key provider |
| `WithKeyProvider(k)` | | yes | Sets the key provider. Takes precedence over `luks_key_file` |

### Write a key provider

- Return a new enclave on every call. `Manager.withKey` destroys the one it receives. See [where key material lives](architecture.md#where-key-material-lives).
- Expect more than one call for one operation. Local `Provision` and a restore that encrypts a plaintext snapshot ask twice, to format and to open. So does the first `Promote` of a replicated volume.
- Use `volID` to select the passphrase if volumes have different ones.
- Return an error when the key is unavailable. The operation then fails and the volume stays closed.
- Never keep the passphrase in a Go string. Strings cannot be erased.
- **Use locked memory from go-enclave.** Build the enclave with `enclave.NewMemory`, `enclave.NewMemoryCopy` or `enclave.NewMemorySized`. Any other kind of enclave is refused with `luks2.ErrNotLockedMemory`.
- Return 8 to 512 bytes. A nil, empty or destroyed enclave is refused.
- Do not add a newline. Every byte counts.

This provider reads the passphrase straight into locked memory. `open` is your own function. It returns a reader and the exact length of the passphrase.

```go
func keysFrom(open func(ctx context.Context, volID string) (io.ReadCloser, int, error)) local.KeyProvider {
	return func(ctx context.Context, volID string) (enclave.ByteAccess, error) {
		r, size, err := open(ctx, volID)
		if err != nil {
			return nil, err
		}
		defer r.Close()

		if size < 8 || size > 512 {
			return nil, fmt.Errorf("passphrase for %q is %d bytes, want 8 to 512", volID, size)
		}
		enc, err := enclave.NewMemorySized(size)
		if err != nil {
			return nil, err
		}
		if err := enc.WithBytes(func(buf []byte) error {
			_, err := io.ReadFull(r, buf)
			return err
		}); err != nil {
			return nil, errors.Join(err, enc.Destroy())
		}
		return enc, nil
	}
}
```

Import go-enclave as `enclave "github.com/jeremyhahn/go-enclave"`.

### Built-in providers

`FileKeyProvider` (`internal/luks/key.go:77`):

- Uses the bytes exactly as stored. **A trailing newline is part of the passphrase.**
- Refuses an empty file. The file size limit is `MaxKeyFileBytes`, 1 MiB.
- Reads straight into locked memory.

`StaticKeyProvider` (`internal/luks/key.go:141`):

- Takes ownership of the enclave given to it. Returns `(KeyProvider, error)`, with an error if the enclave is nil or no longer live.
- Keeps that enclave for as long as the program runs. Call `enclave.WipeAll` when the program exits.

## Configuration

| Key | Local | Replicated |
|---|---|---|
| `encrypted` | A boolean, default `false` | `true` or `false` only. Default `false` |
| `luks_key_file` | An absolute, clean path. Its location is checked at every mount, and at attach while a volume of the provider is mounted. It is not checked at startup | An absolute, clean path. Must differ from `replication_secret_file` |

| Combination | Local | Replicated |
|---|---|---|
| Encryption on, no key source | `ErrInvalidArgument` | `ErrInvalidArgument` |
| Key source, encryption off | Allowed. New volumes are plaintext, existing encrypted volumes still open | `ErrInvalidArgument`, because nothing would be encrypted |

A key file in a place that the local provider refuses gives `ErrKeyFileInsideVolume` or `ErrKeyFileUnresolvable`. See [mount-guards](../mount-guards/engineering.md#key-file-placement).

The replicated `encrypted` setting applies to every volume of the provider, not only to new ones. Set it the same way on both nodes.

## Container format

Pinned in `internal/luks/manager.go:45` onwards, except the sector size (`internal/luks/native_linux.go:60`) and the calibration target (`internal/luks/native_linux.go:63`).

| Parameter | Value |
|---|---|
| Version | LUKS2 |
| Cipher | `aes`, `xts-plain64`, 512-bit key |
| Key derivation | PBKDF2 with SHA-512. The iteration count is calibrated on the formatting host with a target of 2 seconds |
| Sector size | 512 bytes |
| Header | 16 MiB (`HeaderBytes`, `internal/luks/manager.go:98`) |

The iteration count depends on the host that formats the volume. The passphrase must be 8 to 512 bytes. The LUKS library checks this each time the passphrase is used and returns `luks2.ErrInvalidCredential`.

The header is added on top of the requested size, so usable capacity is what was asked for.

## Mappings

| Provider | Path |
|---|---|
| Local | `/dev/mapper/bs-<vg>_<volume>` |
| Replicated | `/dev/mapper/bsr-<vg>.<resource>` |

A mapping belongs to a volume only if its backing device has the volume's major and minor numbers. The name alone is not enough.

## Life cycle

| Event | Local | Replicated |
|---|---|---|
| Format | Provision | First promotion, only if the device has no signature |
| Open | Attach. Also, for the length of the call: Provision, a restore that encrypts a plaintext snapshot, and Resize of a detached volume | Promote |
| Close | Detach, Delete | Demote, and before Detach and Delete |
| Unlock fails | Attach fails and deactivates what it activated | Promote fails and demotes again if this call promoted |

- The local provider detects encryption from the device. A provider that does not encrypt new volumes still opens encrypted ones when it has a key.
- The replicated provider returns `ErrInvalidArgument` when the device carries some other signature. It formats only a device on which it finds no signature.
- `Demote` closes the container before it changes the role. If the role change then fails, the container stays closed until the next `Promote`.

### Resize

- **Local:** an attached encrypted volume is refused with `ErrResizeWhileAttached` (`pkg/local/luks.go:100`). Detach it first. The XFS exception is in [local-volumes](../local-volumes/engineering.md#resize).
- **Replicated:** if the container is closed, the device grows and the filesystem grows at the next mount. If an open mapping is smaller than its device, the call returns `ErrMappingStale` (`pkg/drbd/luks.go:69`). Unmount, demote, promote, then repeat the resize.

### Restored volumes

For the local provider:

- An encrypted snapshot is copied with its header. The copy has the same UUID, master key and passphrase as its source.
  It is not formatted again. A new master key would make the copied data unreadable.
- The key provider is asked for the new volume's ID, and that key is tested against the snapshot before anything is created. A mismatch returns `ErrInvalidArgument`.
- A provider that keys by volume ID must therefore return the source's passphrase for the new ID.
- A plaintext snapshot restored with encryption on gets a new container and its own master key.
  The data is copied through the opened mapping, so no plaintext is written to the new volume.
- Restoring an encrypted snapshot needs a key provider even when encryption is off.

For the replicated provider:

- The snapshot is copied byte for byte, header included. The copy has the same UUID, master key and passphrase as its source.
- The key is not tested during the restore. It is first used at promotion.
- A plaintext snapshot is not encrypted by the restore. With encryption on, `Promote` refuses a copy that carries a filesystem with `ErrInvalidArgument`.

## Key changes

There is no rotation. `FileKeyProvider` re-reads its file on every call, so a replaced file takes effect without a restart. That changes only the passphrase presented, not the one the container accepts. Replacing the file without changing the keyslot makes the volume impossible to open.

## Error semantics

| Error | Meaning |
|---|---|
| `ErrResizeWhileAttached` | Local resize of an attached encrypted volume. It does not match `ErrUnsupported` |
| `ErrMappingStale` | Replicated mapping is smaller than its device. The device part of the resize stands |
| `ErrNotUnlocked` (`pkg/drbd/luks.go:123`) | The replicated volume's container is closed. Promote first |
| No sentinel. Text built by `LockedMemoryError` (`internal/luks/key.go:176`) | Locked memory could not be allocated. The text names `RLIMIT_MEMLOCK` and how to raise it |
| `ErrUnsupported` | Not running on Linux |
| No sentinel. Text from `Manager.key` | The volume is encrypted and no key provider is configured, or the key provider returned a nil, empty or destroyed enclave |
| No sentinel. Text from `Manager.ownMapping` | The mapping name is in use over a different device. Close or rename that mapping first |
| `dmcrypt.ErrKeyringUnavailable` (go-luks2) | The kernel keyring could not hold or release the volume key. The [startup check](../privilege-preflight/engineering.md#capabilities) finds this earlier |
| `luks2.ErrNotLockedMemory` (go-luks2) | The key is not in go-enclave locked memory. Build it with one of the constructors under [Write a key provider](#write-a-key-provider) |
| `luks2.ErrWrongKey` (go-luks2) | The passphrase opens no keyslot of the container |
| `luks2.ErrInvalidCredential` (go-luks2) | The passphrase is shorter than 8 or longer than 512 bytes |

## Invariants

- The enclave that a key provider returns lives for one operation. `Manager.withKey` destroys it on every path.
- There is no fallback to unprotected memory.
- Deciding whether a key fits (`TestPassphrase`) does not create a mapping.
- Sizes of existing containers and mappings are read back from the header and the kernel. Only a new volume is sized with the constant `HeaderBytes`.

### Custody check

`make guards` runs `KeyMaterialCustody` (`internal/guards/custody.go:226`). `make lint` includes it. It enforces four rules:

1. Enclave contents are read only in the functions listed in `borrowWindows`.
2. Formatting, opening and key testing on the backend are called only from `internal/luks`.
3. A byte-slice parameter named `key` or `passphrase` may only be passed on as a call argument. It may not be stored or copied.
4. No exported function or method has a parameter or named result that carries key material as a string or byte slice. This covers methods of exported interfaces and exported function types. Key material is recognised by a name that ends in a word such as `key`, `passphrase`, `secret`, `password` or `token`, also when `bytes`, `data` or `material` follows it. A string named only `key` is allowed, because it is a lookup key.

If any code reads an enclave, `FileKeyProvider` must exist and read one exactly once. Otherwise the scan fails, so the check cannot pass without examining anything.

It examines the Linux and Windows builds with the `drbd` tag. It does not examine test files. It cannot see a callee that copies the bytes it is lent, an exported struct field, an unnamed parameter, or key material under an unrelated name. Review for those by hand.

## Persistence

The container header is on the volume itself. The local provider also records the header size in the LVM tag `blockstore.luks-header=<bytes>`, so a detached volume can report its usable size. The tag `blockstore.unlocked-by=<node>:<boot>` records which node opened the volume, and in which boot. [Mapping inspection](../mount-guards/engineering.md#mapping-inspection) uses it. No key material is written.

### Compatibility

- Containers made by earlier releases open, and so do containers that `cryptsetup` formatted, if the passphrase is 8 to 512 bytes long.
- **Before 0.4.0-alpha that limit was not enforced.** A volume with a shorter or longer passphrase does not open with a later release. Before you upgrade, copy its data to a volume with a passphrase inside the limit.

## Test strategy

| Target | Covers | Needs |
|---|---|---|
| `make test` | Key lifetime, format parameters, provider behaviour over fakes | Nothing |
| `make guards` | The custody check | Nothing |
| `make test-kernel-dm` | Looking up mapping names on a live device-mapper | `CAP_SYS_ADMIN` and access to `/dev/mapper/control`. `Native.Mapping` calls `dmcrypt.Lookup`, and the kernel refuses that call without the capability |
| `make integration-test-local` | Encrypted life cycle, wrong key, foreign mapping, re-encrypting restore | Root. See [local-volumes](../local-volumes/engineering.md#test-strategy) |
| `make integration-test-cryptsetup` | A container formatted by `cryptsetup` still opens | Root, `cryptsetup`, loop devices and lvm2 |

`TestNativeFormatProducesTheHeaderTheSizingConstantAssumes` checks `HeaderBytes` against a real format.

## Observability

Encryption writes no logs and exports no metrics. Errors name the operation and never the passphrase. `sudo dmsetup ls --target crypt` lists open mappings.
