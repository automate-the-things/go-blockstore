// A fixture, not real code: lentKey's WithBytes as the linux build has it. It is
// in the forwarding window, but it does more than forward: it passes a callback of its
// own, so the bytes reach a function that can read them, or forwards from a receiver it
// has changed or let change: by an assignment, through an address, or by a method on a
// pointer, called or taken as a value, of the receiver or of a field of it. The scan reads
// one declaration of the method for each configuration, so these share this body, and
// each forwards from a branch of its own.

package luks

// which picks a branch of WithBytes below.
var which int

// swap changes the receiver it is called on: Go takes the address of k for it.
func (k *lentKey) swap() { k.ByteAccess = lentKey{} }

func (k lentKey) WithBytes(fn func([]byte) error) error {
	switch which {
	case 0:
		k = lentKey{ByteAccess: lentKey{}} // the receiver, replaced
		return k.ByteAccess.WithBytes(fn)
	case 1:
		k.ByteAccess = lentKey{} // its embedded ByteAccess, replaced
		return k.ByteAccess.WithBytes(fn)
	case 2:
		held := &k.ByteAccess // the same, through its address
		*held = lentKey{}
		return k.ByteAccess.WithBytes(fn)
	case 3:
		k.swap() // a method on its pointer
		return k.ByteAccess.WithBytes(fn)
	case 4:
		swap := k.swap // the same, as a method value
		swap()
		return k.ByteAccess.WithBytes(fn)
	case 5:
		_ = k.m.Format(nil, "", "") // a method on the pointer of a field
		return k.ByteAccess.WithBytes(fn)
	}
	return k.ByteAccess.WithBytes(func(b []byte) error { return fn(b) })
}
