// A fixture, not real code: lentKey's WithBytes as the linux build has it. It is
// in the forwarding window, but the callback it passes on is not the one it was
// given, so the bytes reach a function that can read them.

package luks

func (k lentKey) WithBytes(fn func([]byte) error) error {
	return k.ByteAccess.WithBytes(func(b []byte) error { return fn(b) })
}
