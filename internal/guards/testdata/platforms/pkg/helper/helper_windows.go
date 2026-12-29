// A fixture, not real code: see helper_linux.go.

package helper

import "github.com/jeremyhahn/go-enclave"

type sealed struct{ enclave.ByteAccess }

type unrelated struct{}

func (unrelated) WithBytes(fn func([]byte) error) error { return fn(nil) }

func SealedOnLinux() unrelated { return unrelated{} }

func SealedOnWindows() sealed { return sealed{} }

func SealedOnNeither() unrelated { return unrelated{} }
