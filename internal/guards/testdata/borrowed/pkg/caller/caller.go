// A fixture, not real code: it hands enclaves to pkg/helper, which reads them. Handing
// one on is no borrow, and taking its method as a value is one.

package caller

import (
	"github.com/jeremyhahn/go-blockstore/internal/guards/testdata/borrowed/pkg/helper"
	"github.com/jeremyhahn/go-enclave"
)

type labeled struct{ enclave.ByteAccess }

func (labeled) Label() string { return "" }

func handOn(enc enclave.ByteAccess) error {
	if err := helper.Read(enc); err != nil {
		return err
	}
	if err := helper.ReadLabeled(labeled{enc}); err != nil {
		return err
	}
	if err := helper.ReadAny(enc); err != nil {
		return err
	}
	return helper.ReadAs[[]byte](enc, nil)
}

func bound(enc enclave.ByteAccess) error { return helper.Call(enc.WithBytes) }

func unbound(enc enclave.ByteAccess) error {
	return helper.Call(func(fn func([]byte) error) error { return enclave.ByteAccess.WithBytes(enc, fn) })
}
