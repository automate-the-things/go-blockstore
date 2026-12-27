// A fixture, not real code: lentKey's WithBytes as the linux build has it. It is
// in the forwarding window, but what it passes on is not what it was given: a callback
// of its own, so the bytes reach a function that can read them, or its own callback to
// another ByteAccess than the one it embeds, put there by an assignment or through an
// address. The scan reads one declaration of the method for each configuration, so
// the ways of changing it share this body, and each forwards from a branch of its own.

package luks

func (k lentKey) WithBytes(fn func([]byte) error) error {
	switch {
	case fn == nil:
		k = lentKey{lentKey{}} // the receiver, replaced
		return k.ByteAccess.WithBytes(fn)
	case k.ByteAccess == nil:
		k.ByteAccess = lentKey{} // its embedded ByteAccess, replaced
		return k.ByteAccess.WithBytes(fn)
	case k == lentKey{}:
		held := &k.ByteAccess // the same, through its address
		*held = lentKey{}
		return k.ByteAccess.WithBytes(fn)
	}
	return k.ByteAccess.WithBytes(func(b []byte) error { return fn(b) })
}
