# Volume encryption: architecture

> **Status: NORMATIVE** · Scope: volume-encryption · Last verified: 2026-12-27
> Conflicts with this document are defects. Fix them here first.

## Problem

A lost disk, or space freed by a deleted volume, must not reveal data. The key must not leak through configuration, process arguments, logs, swap or ordinary Go memory.

## Chosen shape

- Encrypted volumes are LUKS2 containers, opened as device-mapper mappings.
- The container is created and opened in process by a Go library. No `cryptsetup` binary runs, so no passphrase passes through a pipe or an argument list.
- The caller supplies a `KeyProvider` (`internal/luks/key.go:62`). It returns the passphrase in locked memory. `Manager.withKey` (`internal/luks/manager.go`) lends it to one operation and then destroys it.
- Both providers use the same code, `internal/luks`, and place the container at different layers.

## Placement

```mermaid
flowchart TB
    subgraph Local
        A1[Logical volume] --> A2[LUKS2] --> A3[Filesystem]
    end
    subgraph Replicated
        B1[Logical volume] --> B2[Replicated device] --> B3[LUKS2] --> B4[Filesystem]
    end
```

- **Local:** the container is inside the logical volume. It is formatted at provision and opened at attach.
- **Replicated:** the container is above replication, so both backing disks and the traffic between peers hold ciphertext. It is opened at promotion and closed at demotion. It is formatted at the first promotion, and only on a device that carries no signature.

## Rejected alternatives

| Alternative | Reason rejected |
|---|---|
| Running `cryptsetup` | Behaviour would depend on which version is installed, if any, and the passphrase would have to leave the process |
| The passphrase as a setting | Settings are logged and copied into support bundles |
| Encryption below replication | Data would cross the network in plaintext |
| Falling back to ordinary memory when locking fails | The key could reach swap, and nobody would know |
| Library default ciphers | A dependency update could change the format of new volumes, and the library's default key derivation is not FIPS-approved. The parameters are pinned |

## Component boundaries

| Component | Owns |
|---|---|
| `internal/luks` | Formatting, opening, closing, key lifetime, mapping identity |
| `pkg/local`, `pkg/drbd` | When to do each of those, and for which device |
| [go-luks2](https://github.com/jeremyhahn/go-luks2) | The LUKS2 header format and the device-mapper calls, in process |
| [go-enclave](https://github.com/jeremyhahn/go-enclave) | Locked memory for key material |
| `internal/guards` | A static check that key material stays inside `internal/luks` |
| The caller | Creating, storing and backing up the passphrase |
| [mount-guards](../mount-guards/architecture.md) | Refusing a key file inside any mounted volume of the provider, or below a mount target. Local provider only |

## Data flow

1. The provider asks `internal/luks` to format or open a volume.
2. `Manager.key` gets the passphrase from the key provider, in locked memory. `Manager.withKey` lends it to go-luks2.
3. To open a container, `Native.Open` recovers the volume key with the passphrase. `dmcrypt.Activate` in go-luks2 puts it in the kernel keyring and gives dm-crypt a reference to it.
4. The kernel creates the mapping. Reads and writes then pass through dm-crypt.

### Where key material lives

| Material | Where | Until |
|---|---|---|
| Passphrase for one operation | Locked memory, returned by the `KeyProvider` | `Manager.withKey` destroys it when the operation ends, also after an error. `Manager.key` destroys one that it refuses |
| Passphrase given to `StaticKeyProvider` | Locked memory, held by the provider | The program calls `enclave.WipeAll` at exit. Nothing in this library destroys it earlier |
| Volume key, in the process | Locked memory, in a `luks2.Key` | `Native.Open` destroys it once the mapping exists or has failed. `Native.TestKey` destroys it after the check |
| Volume key, in the kernel keyring | One entry | `dmcrypt.Activate` releases it before it returns, also after an error |
| Volume key, in dm-crypt | Kernel memory | `Native.Close` removes the mapping with `dmcrypt.Deactivate` |

Only the LUKS2 header and the ciphertext are stored on the device.

## Trust boundaries

- **Key material** crosses into the providers only as an `enclave.ByteAccess`, which is locked memory. The built-in file provider reads the key file straight into that memory. A key provider gives up ownership of what it returns.
- **The volume key** reaches dm-crypt as a reference to a kernel key, never as text in the mapping table.
- **Foreign mappings** are not trusted. A mapping with the expected name over a different device is an error, not a match.
- **An open volume is plaintext** to root on that node. Encryption protects data at rest only.

## What it deliberately does not do

- **It does not rotate keys.** There is no operation to add, remove or change a keyslot, or to re-encrypt a volume.
- It does not generate, escrow or back up passphrases. A lost passphrase means lost data.
- It does not resize an open mapping. A mapping takes its size from the device when it is opened.
- It does not convert an existing plaintext volume in place. Restoring a plaintext snapshot through an encrypting local provider makes an encrypted copy.

## Known limits

- **Linux only.** On other systems every encryption operation returns `ErrUnsupported`.
- **A restored encrypted volume shares its source's master key** and passphrase, because the container is copied whole.
- **A container with more than one data segment**, such as one left by another tool's interrupted re-encryption, does not attach. The local provider refuses to size it.
- **Custom key providers are outside the key-file containment check.** Only `luks_key_file` is checked, and only by the local provider.
- **The static custody check has gaps.** See [engineering](engineering.md#custody-check).
