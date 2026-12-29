// A fixture, not real code: lentKey's WithBytes as the windows build has it. It
// passes on its parameter, but not the callback it was given: the parameter was
// assigned to first.

package luks

func (k lentKey) WithBytes(fn func([]byte) error) error {
	fn = func([]byte) error { return nil }
	return k.ByteAccess.WithBytes(fn)
}
