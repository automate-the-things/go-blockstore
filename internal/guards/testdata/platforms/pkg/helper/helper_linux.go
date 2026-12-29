// A fixture, not real code: each function returns an enclave's wrapper on the platform it
// is named after, and on the other a type that only has a method of the same name.

package helper

import "github.com/jeremyhahn/go-enclave"

type sealed struct{ enclave.ByteAccess }

type unrelated struct{}

func (unrelated) WithBytes(fn func([]byte) error) error { return fn(nil) }

func SealedOnLinux() sealed { return sealed{} }

func SealedOnWindows() unrelated { return unrelated{} }

func SealedOnNeither() unrelated { return unrelated{} }
