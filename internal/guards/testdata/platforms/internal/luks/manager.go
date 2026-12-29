// A fixture, not real code: the borrow window the scanner is anchored on.

package luks

import "github.com/jeremyhahn/go-enclave"

func FileKeyProvider(enc enclave.ByteAccess) error {
	return enc.WithBytes(func([]byte) error { return nil })
}
