### Changed

- **BREAKING: go-enclave v0.12.0-alpha (from v0.8.0-alpha) and go-luks2
  v1.0.3-rc.1 (from v1.0.0-rc.2)** (#110). go-enclave removed the concrete
  `MemoryEnclave` type in v0.9, and go-luks2 now takes and returns its
  `enclave.ByteAccess` interface. Every key and secret type in this module
  moves with them: `KeyProvider`, `SecretProvider` and `StaticKeyProvider` in
  `pkg/local` and `pkg/drbd` now use `enclave.ByteAccess` instead of
  `*enclave.MemoryEnclave`. Construct one with `enclave.NewMemory`,
  `NewMemoryCopy` or `NewMemorySized` (formerly `NewMemoryEnclave...`).
- A nil `ByteAccess` is outside go-enclave's contract, where a nil
  `*MemoryEnclave` was a valid receiver. A `KeyProvider` or `SecretProvider`
  that returns a nil enclave without an error, a nil `StaticKeyProvider`
  enclave and a nil key given to the native LUKS backend are each refused with
  an error and never called.
- The key-material custody guard now holds `enclave.ByteAccess.WithBytes` to
  its borrow windows, as it did `MemoryEnclave.WithBytes`.
- The `go` directive and CI's `GO_VERSION` move from 1.27.2 to 1.27.4, the
  floor go-enclave v0.12.0-alpha requires. `golang.org/x/sys` moves to v0.50.0
  and `golang.org/x/crypto` to v0.58.0 by minimal version selection.
